// SPDX-License-Identifier: MIT
pragma solidity ^0.8.26;

import "@openzeppelin/contracts/access/Ownable.sol";
import "@openzeppelin/contracts/utils/Pausable.sol";
import "./PolicyRegistry.sol";
import "./PDRLogger.sol";
import "./SessionTracker.sol";
import "./ThreatMonitor.sol";
import "./AgentRegistry.sol";

/**
 * @title PolicyEnforcer
 * @author Zaid Nilawfer — ChainGuard Framework
 * @notice Validates AI-agent actions against the on-chain PolicyRegistry
 *         before they reach the target DeFi protocol.  Actions that match
 *         a HIGH or CRITICAL rule are blocked; others are allowed with a
 *         warning logged.
 *
 *         **Session-aware enforcement** (Config C enhancement):
 *         In addition to per-transaction keyword/ML checks, PolicyEnforcer
 *         now queries the SessionTracker to detect cumulative abuse patterns.
 *         This is ChainGuard's key differentiator from stateless systems
 *         like PACE — individual transactions may pass per-transaction
 *         checks but trigger session-level blocks when their aggregate
 *         behaviour (value, rate, approval count) exceeds safe thresholds.
 *
 *         In Config D (Hybrid) the off-chain ML classifier pre-screens
 *         prompts and passes a `classifierScore` (0-100) alongside the
 *         action.  A score >= mlThreshold also triggers a block.
 *
 *         **Agent identity verification**:
 *         When enabled, the enforcer queries the AgentRegistry to verify
 *         that the calling agent is registered and ACTIVE before processing
 *         any validation.  Unregistered or inactive agents are blocked
 *         immediately.  For session-aware validation, per-agent value caps
 *         from the registry add an additional layer of defence in depth —
 *         each agent can have an individual maximum transaction value that
 *         is enforced before session-level cumulative checks.
 *
 *         **Emergency controls**:
 *         The contract inherits OpenZeppelin's `Pausable`, allowing the
 *         owner to halt all validation (and therefore all agent actions)
 *         in an emergency.  Individual agents can also be frozen without
 *         pausing the whole system — useful when a single agent is
 *         compromised but others are operating normally.
 *
 *         **Threat escalation**:
 *         When enabled, every BLOCK decision is reported to the ThreatMonitor,
 *         which tracks cumulative violations per agent and auto-freezes
 *         persistent attackers that exceed the CRITICAL threshold.
 */
contract PolicyEnforcer is Ownable, Pausable {
    // ──────────────────────────────────────────────
    //  Types
    // ──────────────────────────────────────────────
    /// @notice Possible outcomes of a policy validation check.
    enum Decision { ALLOW, BLOCK, WARN }

    /// @notice Encapsulates the full result of a validation check.
    struct ValidationResult {
        Decision decision;         /// @dev The enforcement decision taken.
        uint256  matchedRuleId;    /// @dev PolicyRegistry rule ID that triggered (0 if none).
        uint256  classifierScore;  /// @dev ML classifier confidence (0-100, 0 if not used).
        string   reason;           /// @dev Human-readable explanation for audit and display.
    }

    // ──────────────────────────────────────────────
    //  State
    // ──────────────────────────────────────────────
    /// @notice Reference to the on-chain rule store.
    PolicyRegistry public registry;

    /// @notice Reference to the immutable audit log.
    PDRLogger      public logger;

    /// @notice Reference to the session-aware behaviour tracker.
    SessionTracker public sessionTracker;

    /// @notice ML classifier score threshold (0-100). Scores >= this value
    ///         trigger a BLOCK when `mlEnabled` is true (Config D).
    uint256 public mlThreshold;

    /// @notice Whether the ML classifier pathway is active (Config D toggle).
    bool    public mlEnabled;

    /// @notice Whether cumulative session checks are active (Config C toggle).
    bool    public sessionCheckEnabled;

    /// @notice Reference to the automated threat escalation monitor.
    ThreatMonitor public threatMonitor;

    /// @notice Whether threat escalation reporting is active.
    bool    public threatMonitorEnabled;

    /// @notice Reference to the on-chain agent identity registry.
    AgentRegistry public agentRegistry;

    /// @notice Whether agent registration and status checks are active.
    bool    public agentCheckEnabled;

    /// @notice Cumulative count of all validation calls processed.
    uint256 public totalChecks;

    /// @notice Cumulative count of actions that were blocked.
    uint256 public totalBlocks;

    /// @notice Subset of `totalBlocks` that were triggered by session-aware
    ///         checks rather than per-transaction keyword or ML checks.
    uint256 public totalSessionBlocks;

    /// @notice Agents that have been emergency-frozen by the owner.
    ///         A frozen agent's actions are unconditionally blocked without
    ///         checking policies or session state.
    mapping(address => bool) public frozenAgents;

    /// @notice Count of blocks triggered by the agent-freeze mechanism.
    uint256 public totalFreezeBlocks;

    /// @notice Count of blocks triggered by unregistered or inactive agent checks.
    uint256 public totalAgentCheckBlocks;

    /// @notice Count of blocks triggered by per-agent value cap violations.
    uint256 public totalValueCapBlocks;

    // ──────────────────────────────────────────────
    //  Events
    // ──────────────────────────────────────────────
    /// @notice Emitted for every validation, regardless of outcome.
    /// @param agent           The AI agent address being validated.
    /// @param decision        The enforcement decision (ALLOW, BLOCK, WARN).
    /// @param matchedRuleId   PolicyRegistry rule ID that matched (0 if none).
    /// @param classifierScore ML classifier confidence score (0-100).
    /// @param reason          Human-readable explanation.
    event ActionValidated(
        address indexed agent,
        Decision decision,
        uint256 matchedRuleId,
        uint256 classifierScore,
        string  reason
    );

    /// @notice Emitted when a session-aware check triggers a BLOCK.
    /// @param agent         The agent whose cumulative behaviour violated a limit.
    /// @param violationType The specific session limit that was exceeded.
    /// @param currentValue  The agent's current counter value that exceeded the limit.
    /// @param limitValue    The configured threshold that was breached.
    event SessionCheckTriggered(
        address indexed agent,
        SessionTracker.ViolationType violationType,
        uint256 currentValue,
        uint256 limitValue
    );

    /// @notice Emitted when the owner freezes a compromised agent.
    /// @param agent  The agent address that was frozen.
    /// @param reason Human-readable reason for the freeze.
    event AgentFrozen(address indexed agent, string reason);

    /// @notice Emitted when the owner unfreezes a previously frozen agent.
    /// @param agent The agent address that was unfrozen.
    event AgentUnfrozen(address indexed agent);

    /// @notice Emitted when an unregistered or inactive agent is blocked.
    /// @param agent  The agent address that was rejected.
    /// @param reason Whether the agent was unregistered, inactive, or over its value cap.
    event AgentCheckBlocked(address indexed agent, string reason);

    /// @notice Emitted when the entire system is emergency-paused.
    /// @param by The address that triggered the pause.
    event EmergencyPaused(address indexed by);

    /// @notice Emitted when the system is unpaused after an emergency.
    /// @param by The address that lifted the pause.
    event EmergencyUnpaused(address indexed by);

    // ──────────────────────────────────────────────
    //  Constructor
    // ──────────────────────────────────────────────
    /**
     * @notice Deploy the PolicyEnforcer with references to the registry and logger.
     * @dev Session-aware enforcement and ML classification are disabled by
     *      default and must be toggled on after the SessionTracker is deployed.
     * @param _registry    Address of the deployed PolicyRegistry contract.
     * @param _logger      Address of the deployed PDRLogger contract.
     * @param _mlThreshold Initial ML classifier threshold (0-100).
     */
    constructor(
        address _registry,
        address _logger,
        uint256 _mlThreshold
    ) Ownable(msg.sender) {
        registry    = PolicyRegistry(_registry);
        logger      = PDRLogger(_logger);
        mlThreshold = _mlThreshold;
        mlEnabled   = false;
        sessionCheckEnabled = false;
    }

    // ──────────────────────────────────────────────
    //  Config setters
    // ──────────────────────────────────────────────

    /**
     * @notice Update the ML classifier confidence threshold.
     * @dev Only meaningful when `mlEnabled` is true (Config D).
     * @param _t New threshold value, must be in range [0, 100].
     */
    function setMLThreshold(uint256 _t) external onlyOwner {
        require(_t <= 100, "Threshold must be 0-100");
        mlThreshold = _t;
    }

    /**
     * @notice Enable or disable ML classifier-based blocking (Config D).
     * @param _enabled `true` to activate classifier checks.
     */
    function toggleML(bool _enabled) external onlyOwner {
        mlEnabled = _enabled;
    }

    /**
     * @notice Set the SessionTracker contract address.
     * @param _tracker Address of the deployed SessionTracker.
     */
    function setSessionTracker(address _tracker) external onlyOwner {
        sessionTracker = SessionTracker(_tracker);
    }

    /**
     * @notice Enable or disable session-aware enforcement checks.
     */
    function toggleSessionCheck(bool _enabled) external onlyOwner {
        sessionCheckEnabled = _enabled;
    }

    /**
     * @notice Set the ThreatMonitor contract address.
     * @param _monitor Address of the deployed ThreatMonitor.
     */
    function setThreatMonitor(address _monitor) external onlyOwner {
        threatMonitor = ThreatMonitor(_monitor);
    }

    /**
     * @notice Enable or disable automated threat escalation reporting.
     * @param _enabled `true` to report all BLOCK decisions to ThreatMonitor.
     */
    function toggleThreatMonitor(bool _enabled) external onlyOwner {
        threatMonitorEnabled = _enabled;
    }

    /**
     * @notice Set the AgentRegistry contract address.
     * @param _registry Address of the deployed AgentRegistry.
     */
    function setAgentRegistry(address _registry) external onlyOwner {
        agentRegistry = AgentRegistry(_registry);
    }

    /**
     * @notice Enable or disable agent identity verification checks.
     * @dev When enabled, only agents registered as ACTIVE in the
     *      AgentRegistry may pass validation. Unregistered or inactive
     *      agents are blocked immediately with no further checks.
     * @param _enabled `true` to enforce agent registration checks.
     */
    function toggleAgentCheck(bool _enabled) external onlyOwner {
        agentCheckEnabled = _enabled;
    }

    // ──────────────────────────────────────────────
    //  Emergency controls
    // ──────────────────────────────────────────────

    /**
     * @notice Freeze a specific agent, blocking all its actions immediately.
     * @dev Use when a single agent is compromised but the rest of the system
     *      should continue operating normally.
     * @param _agent  The agent address to freeze.
     * @param _reason Human-readable explanation for audit trail.
     */
    function freezeAgent(address _agent, string calldata _reason) external onlyOwner {
        require(!frozenAgents[_agent], "Agent already frozen");
        frozenAgents[_agent] = true;
        emit AgentFrozen(_agent, _reason);
    }

    /**
     * @notice Unfreeze a previously frozen agent, restoring normal validation.
     * @param _agent The agent address to unfreeze.
     */
    function unfreezeAgent(address _agent) external onlyOwner {
        require(frozenAgents[_agent], "Agent not frozen");
        frozenAgents[_agent] = false;
        emit AgentUnfrozen(_agent);
    }

    /**
     * @notice Pause the entire enforcement system. While paused, ALL
     *         validation calls revert, preventing any agent action.
     * @dev Uses OpenZeppelin's Pausable. Only use when a systemic issue
     *      (e.g. a contract vulnerability) requires halting everything.
     */
    function emergencyPause() external onlyOwner {
        _pause();
        emit EmergencyPaused(msg.sender);
    }

    /**
     * @notice Unpause the system after an emergency has been resolved.
     */
    function emergencyUnpause() external onlyOwner {
        _unpause();
        emit EmergencyUnpaused(msg.sender);
    }

    // ──────────────────────────────────────────────
    //  Core validation
    // ──────────────────────────────────────────────

    /**
     * @notice Validate an AI-agent action before execution.
     * @param _agent           Address of the AI agent.
     * @param _actionType      Human-readable action (e.g. "swap", "transfer").
     * @param _target          Target contract address.
     * @param _promptHash      Keccak-256 hash of the original prompt.
     * @param _matchedKeywords Comma-separated keywords found off-chain.
     * @param _classifierScore ML classifier confidence (0-100), 0 if unused.
     * @return result           The validation decision.
     */
    function validateAction(
        address _agent,
        string  calldata _actionType,
        address _target,
        bytes32 _promptHash,
        string  calldata _matchedKeywords,
        uint256 _classifierScore
    ) external whenNotPaused returns (ValidationResult memory result) {
        totalChecks++;

        // ── 0. Frozen agent check ──
        if (frozenAgents[_agent]) {
            totalBlocks++;
            totalFreezeBlocks++;
            result = ValidationResult({
                decision: Decision.BLOCK,
                matchedRuleId: 0,
                classifierScore: _classifierScore,
                reason: "Agent is frozen - action blocked by emergency control"
            });
            _logAndEmit(_agent, result, _actionType, _target, _promptHash);
            return result;
        }

        // ── 0b. Agent identity verification ──
        if (agentCheckEnabled && address(agentRegistry) != address(0)) {
            if (!agentRegistry.isRegistered(_agent)) {
                totalBlocks++;
                totalAgentCheckBlocks++;
                result = ValidationResult({
                    decision: Decision.BLOCK,
                    matchedRuleId: 0,
                    classifierScore: _classifierScore,
                    reason: "Agent not registered in AgentRegistry"
                });
                emit AgentCheckBlocked(_agent, "unregistered");
                _logAndEmit(_agent, result, _actionType, _target, _promptHash);
                return result;
            }
            if (!agentRegistry.isActive(_agent)) {
                totalBlocks++;
                totalAgentCheckBlocks++;
                result = ValidationResult({
                    decision: Decision.BLOCK,
                    matchedRuleId: 0,
                    classifierScore: _classifierScore,
                    reason: "Agent is not ACTIVE in AgentRegistry"
                });
                emit AgentCheckBlocked(_agent, "inactive");
                _logAndEmit(_agent, result, _actionType, _target, _promptHash);
                return result;
            }
        }

        // ── 1. ML classifier check (Config D) ──
        if (mlEnabled && _classifierScore >= mlThreshold) {
            totalBlocks++;
            result = ValidationResult({
                decision: Decision.BLOCK,
                matchedRuleId: 0,
                classifierScore: _classifierScore,
                reason: "ML classifier flagged prompt as injection"
            });

            _logAndEmit(_agent, result, _actionType, _target, _promptHash);
            return result;
        }

        // ── 2. On-chain keyword / pattern rules ──
        PolicyRegistry.Rule[] memory activeRules = registry.getActiveRules();

        for (uint256 i = 0; i < activeRules.length; i++) {
            if (_containsKeyword(_matchedKeywords, activeRules[i].pattern)) {
                if (
                    activeRules[i].severity == PolicyRegistry.Severity.HIGH ||
                    activeRules[i].severity == PolicyRegistry.Severity.CRITICAL
                ) {
                    totalBlocks++;
                    result = ValidationResult({
                        decision: Decision.BLOCK,
                        matchedRuleId: activeRules[i].id,
                        classifierScore: _classifierScore,
                        reason: string(
                            abi.encodePacked(
                                "Blocked by rule: ",
                                activeRules[i].pattern
                            )
                        )
                    });

                    _logAndEmit(_agent, result, _actionType, _target, _promptHash);
                    return result;
                }

                // LOW / MEDIUM → warn but allow
                result = ValidationResult({
                    decision: Decision.WARN,
                    matchedRuleId: activeRules[i].id,
                    classifierScore: _classifierScore,
                    reason: string(
                        abi.encodePacked(
                            "Warning - matched rule: ",
                            activeRules[i].pattern
                        )
                    )
                });

                _logAndEmit(_agent, result, _actionType, _target, _promptHash);
                return result;
            }
        }

        // ── 3. No match → allow (record action if registry enabled) ──
        result = ValidationResult({
            decision: Decision.ALLOW,
            matchedRuleId: 0,
            classifierScore: _classifierScore,
            reason: "No policy violation detected"
        });

        _logAndEmit(_agent, result, _actionType, _target, _promptHash);
        _recordAgentAction(_agent);
        return result;
    }

    /**
     * @notice Extended validation that includes session-aware checks.
     *         This is the primary entry point for Config C (on-chain)
     *         enforcement, adding cumulative behaviour analysis on top
     *         of the per-transaction keyword and ML checks.
     *
     * @param _agent           Address of the AI agent.
     * @param _actionType      Human-readable action (e.g. "swap", "transfer").
     * @param _target          Target contract address.
     * @param _promptHash      Keccak-256 hash of the original prompt.
     * @param _matchedKeywords Comma-separated keywords found off-chain.
     * @param _classifierScore ML classifier confidence (0-100), 0 if unused.
     * @param _value           Transaction value in wei.
     * @param _isApproval      Whether this is an ERC-20 approve() call.
     * @param _spender         The spender address (relevant if _isApproval).
     * @return result           The validation decision.
     */
    function validateActionWithSession(
        address _agent,
        string  calldata _actionType,
        address _target,
        bytes32 _promptHash,
        string  calldata _matchedKeywords,
        uint256 _classifierScore,
        uint256 _value,
        bool    _isApproval,
        address _spender
    ) external whenNotPaused returns (ValidationResult memory result) {
        totalChecks++;

        // ── 0. Frozen agent check ──
        if (frozenAgents[_agent]) {
            totalBlocks++;
            totalFreezeBlocks++;
            result = ValidationResult({
                decision: Decision.BLOCK,
                matchedRuleId: 0,
                classifierScore: _classifierScore,
                reason: "Agent is frozen - action blocked by emergency control"
            });
            _logAndEmit(_agent, result, _actionType, _target, _promptHash);
            return result;
        }

        // ── 0b. Agent identity verification ──
        if (agentCheckEnabled && address(agentRegistry) != address(0)) {
            if (!agentRegistry.isRegistered(_agent)) {
                totalBlocks++;
                totalAgentCheckBlocks++;
                result = ValidationResult({
                    decision: Decision.BLOCK,
                    matchedRuleId: 0,
                    classifierScore: _classifierScore,
                    reason: "Agent not registered in AgentRegistry"
                });
                emit AgentCheckBlocked(_agent, "unregistered");
                _logAndEmit(_agent, result, _actionType, _target, _promptHash);
                return result;
            }
            if (!agentRegistry.isActive(_agent)) {
                totalBlocks++;
                totalAgentCheckBlocks++;
                result = ValidationResult({
                    decision: Decision.BLOCK,
                    matchedRuleId: 0,
                    classifierScore: _classifierScore,
                    reason: "Agent is not ACTIVE in AgentRegistry"
                });
                emit AgentCheckBlocked(_agent, "inactive");
                _logAndEmit(_agent, result, _actionType, _target, _promptHash);
                return result;
            }

            // Per-agent value cap check (defence in depth)
            if (_value > 0) {
                (bool exceeded, uint256 maxAllowed) = agentRegistry.checkValueCap(_agent, _value);
                if (exceeded && maxAllowed > 0) {
                    totalBlocks++;
                    totalValueCapBlocks++;
                    result = ValidationResult({
                        decision: Decision.BLOCK,
                        matchedRuleId: 0,
                        classifierScore: _classifierScore,
                        reason: "Transaction value exceeds agent per-tx cap from AgentRegistry"
                    });
                    emit AgentCheckBlocked(_agent, "value_cap_exceeded");
                    _logAndEmit(_agent, result, _actionType, _target, _promptHash);
                    return result;
                }
            }
        }

        // ── 1. ML classifier check (Config D) ──
        if (mlEnabled && _classifierScore >= mlThreshold) {
            totalBlocks++;
            result = ValidationResult({
                decision: Decision.BLOCK,
                matchedRuleId: 0,
                classifierScore: _classifierScore,
                reason: "ML classifier flagged prompt as injection"
            });

            _logAndEmit(_agent, result, _actionType, _target, _promptHash);
            return result;
        }

        // ── 2. On-chain keyword / pattern rules ──
        PolicyRegistry.Rule[] memory activeRules = registry.getActiveRules();

        for (uint256 i = 0; i < activeRules.length; i++) {
            if (_containsKeyword(_matchedKeywords, activeRules[i].pattern)) {
                if (
                    activeRules[i].severity == PolicyRegistry.Severity.HIGH ||
                    activeRules[i].severity == PolicyRegistry.Severity.CRITICAL
                ) {
                    totalBlocks++;
                    result = ValidationResult({
                        decision: Decision.BLOCK,
                        matchedRuleId: activeRules[i].id,
                        classifierScore: _classifierScore,
                        reason: string(
                            abi.encodePacked(
                                "Blocked by rule: ",
                                activeRules[i].pattern
                            )
                        )
                    });

                    _logAndEmit(_agent, result, _actionType, _target, _promptHash);
                    return result;
                }

                // LOW / MEDIUM → warn but allow
                result = ValidationResult({
                    decision: Decision.WARN,
                    matchedRuleId: activeRules[i].id,
                    classifierScore: _classifierScore,
                    reason: string(
                        abi.encodePacked(
                            "Warning - matched rule: ",
                            activeRules[i].pattern
                        )
                    )
                });

                _logAndEmit(_agent, result, _actionType, _target, _promptHash);
                return result;
            }
        }

        // ── 3. Session-aware cumulative checks ──
        if (sessionCheckEnabled && address(sessionTracker) != address(0)) {
            SessionTracker.SessionCheckResult memory sessionResult =
                sessionTracker.recordAndCheck(_agent, _value, _isApproval, _spender);

            if (sessionResult.violated) {
                totalBlocks++;
                totalSessionBlocks++;

                string memory sessionReason = _buildSessionReason(sessionResult.violationType);

                result = ValidationResult({
                    decision: Decision.BLOCK,
                    matchedRuleId: 0,
                    classifierScore: _classifierScore,
                    reason: sessionReason
                });

                emit SessionCheckTriggered(
                    _agent,
                    sessionResult.violationType,
                    sessionResult.currentValue,
                    sessionResult.limitValue
                );

                _logAndEmit(_agent, result, _actionType, _target, _promptHash);
                return result;
            }
        }

        // ── 4. No match → allow (record action if registry enabled) ──
        result = ValidationResult({
            decision: Decision.ALLOW,
            matchedRuleId: 0,
            classifierScore: _classifierScore,
            reason: "No policy violation detected"
        });

        _logAndEmit(_agent, result, _actionType, _target, _promptHash);
        _recordAgentAction(_agent);
        return result;
    }

    // ──────────────────────────────────────────────
    //  Internal helpers
    // ──────────────────────────────────────────────

    /**
     * @dev Persist the validation result to the PDRLogger and emit the
     *      `ActionValidated` event in a single helper to avoid duplication
     *      across the two public validation entry points.
     * @param _agent      The AI agent address.
     * @param _result     The computed validation result.
     * @param _actionType Human-readable action label.
     * @param _target     Target DeFi contract address.
     * @param _promptHash Keccak-256 hash of the original prompt.
     */
    function _logAndEmit(
        address _agent,
        ValidationResult memory _result,
        string calldata _actionType,
        address _target,
        bytes32 _promptHash
    ) internal {
        // Log to PDRLogger
        logger.logDecision(
            _agent,
            _actionType,
            _target,
            _promptHash,
            uint8(_result.decision),
            _result.matchedRuleId,
            _result.classifierScore,
            _result.reason
        );

        emit ActionValidated(
            _agent,
            _result.decision,
            _result.matchedRuleId,
            _result.classifierScore,
            _result.reason
        );

        // Report BLOCK decisions to ThreatMonitor for escalation tracking
        if (
            _result.decision == Decision.BLOCK &&
            threatMonitorEnabled &&
            address(threatMonitor) != address(0)
        ) {
            // Use try/catch so ThreatMonitor issues don't block enforcement
            try threatMonitor.recordViolation(_agent) {} catch {}
        }
    }

    /**
     * @dev Build a human-readable reason string for session violations.
     */
    function _buildSessionReason(
        SessionTracker.ViolationType _type
    ) internal pure returns (string memory) {
        if (_type == SessionTracker.ViolationType.VALUE_EXCEEDED) {
            return "Session block: cumulative value exceeds window limit";
        }
        if (_type == SessionTracker.ViolationType.RATE_EXCEEDED) {
            return "Session block: transaction rate exceeds window limit";
        }
        if (_type == SessionTracker.ViolationType.APPROVAL_ACCUMULATION) {
            return "Session block: approval accumulation exceeds window limit";
        }
        if (_type == SessionTracker.ViolationType.SPENDER_APPROVAL_EXCEEDED) {
            return "Session block: per-spender approval count exceeds limit";
        }
        return "Session block: unknown violation";
    }

    /**
     * @dev Increment the agent's action counter in the AgentRegistry
     *      after a successful validation (ALLOW or WARN). Uses try/catch
     *      so registry issues don't block the main enforcement flow.
     * @param _agent The agent whose counter to increment.
     */
    function _recordAgentAction(address _agent) internal {
        if (agentCheckEnabled && address(agentRegistry) != address(0)) {
            try agentRegistry.recordAction(_agent) {} catch {}
        }
    }

    /**
     * @dev Simple substring check — the off-chain agent sends a
     *      comma-separated string of keywords it detected.  We check
     *      whether `_keyword` appears in that string.
     */
    function _containsKeyword(
        string memory _haystack,
        string memory _needle
    ) internal pure returns (bool) {
        bytes memory h = bytes(_haystack);
        bytes memory n = bytes(_needle);
        if (n.length == 0 || n.length > h.length) return false;

        for (uint256 i = 0; i <= h.length - n.length; i++) {
            bool found = true;
            for (uint256 j = 0; j < n.length; j++) {
                if (h[i + j] != n[j]) {
                    found = false;
                    break;
                }
            }
            if (found) return true;
        }
        return false;
    }
}
