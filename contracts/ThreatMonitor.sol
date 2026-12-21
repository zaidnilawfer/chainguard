// SPDX-License-Identifier: MIT
pragma solidity ^0.8.26;

import "@openzeppelin/contracts/access/Ownable.sol";

/**
 * @title ThreatMonitor
 * @author Zaid Nilawfer — ChainGuard Framework
 * @notice Automated threat-level escalation for AI agents based on
 *         cumulative policy violations.  When an agent accumulates
 *         violations faster than a configured cooldown allows, the
 *         ThreatMonitor progressively escalates the response from
 *         advisory warnings to automatic agent freezing.
 *
 *         This addresses a gap in existing frameworks like PACE which
 *         perform stateless per-transaction checks — a persistent
 *         attacker that keeps probing with slightly different prompts
 *         will be caught by the escalation logic even if each individual
 *         probe is just below the blocking threshold.
 *
 *         **Threat Levels**:
 *           - NORMAL (0):   No special restrictions.
 *           - ELEVATED (1): Advisory — operator is notified via event.
 *           - HIGH (2):     Agent is flagged for manual review.
 *           - CRITICAL (3): Agent is auto-frozen via PolicyEnforcer callback.
 *
 *         **Cooldown**: After a configurable period with no new violations,
 *         an agent's threat level decays back toward NORMAL, allowing
 *         legitimate agents that triggered a false positive to recover.
 *
 *         Only authorised callers (typically the PolicyEnforcer) may
 *         record violations.  The contract owner configures thresholds,
 *         cooldown durations, and the auto-freeze callback.
 */
contract ThreatMonitor is Ownable {
    // ──────────────────────────────────────────────
    //  Types
    // ──────────────────────────────────────────────

    /// @notice Progressive threat levels for agent risk assessment.
    enum ThreatLevel { NORMAL, ELEVATED, HIGH, CRITICAL }

    /// @notice Per-agent threat state tracked by the monitor.
    struct AgentThreat {
        ThreatLevel level;              // Current threat level
        uint256     violationCount;     // Total violations in current escalation period
        uint256     lastViolationTime;  // Timestamp of most recent violation
        uint256     escalatedAt;        // When the current level was reached
        uint256     windowStart;        // Start of the current counting window
    }

    /// @notice Thresholds that govern escalation between threat levels.
    struct EscalationConfig {
        uint256 elevatedThreshold;   // Violations to reach ELEVATED
        uint256 highThreshold;       // Violations to reach HIGH
        uint256 criticalThreshold;   // Violations to reach CRITICAL (auto-freeze)
        uint256 countingWindow;      // Window in seconds for counting violations
        uint256 cooldownDuration;    // Seconds of silence before level decays
    }

    // ──────────────────────────────────────────────
    //  State
    // ──────────────────────────────────────────────

    /// @notice Per-agent threat tracking data.
    mapping(address => AgentThreat) public threats;

    /// @notice Global escalation thresholds and timing configuration.
    EscalationConfig public config;

    /// @notice Addresses permitted to record violations (typically PolicyEnforcer).
    mapping(address => bool) public authorisedCallers;

    /// @notice Interface for auto-freeze callback — set to PolicyEnforcer address.
    address public enforcerAddress;

    /// @notice Total number of escalation events across all agents.
    uint256 public totalEscalations;

    /// @notice Total number of auto-freeze actions triggered.
    uint256 public totalAutoFreezes;

    /// @notice Total number of cooldown-based de-escalations.
    uint256 public totalDeescalations;

    // ──────────────────────────────────────────────
    //  Events
    // ──────────────────────────────────────────────

    /// @notice Emitted when an agent's threat level increases.
    /// @param agent      The agent whose threat level was escalated.
    /// @param fromLevel  The previous threat level.
    /// @param toLevel    The new, higher threat level.
    /// @param violations The violation count that triggered escalation.
    event ThreatEscalated(
        address indexed agent,
        ThreatLevel fromLevel,
        ThreatLevel toLevel,
        uint256 violations
    );

    /// @notice Emitted when an agent's threat level decreases due to cooldown.
    /// @param agent     The agent whose threat level was de-escalated.
    /// @param fromLevel The previous threat level.
    /// @param toLevel   The new, lower threat level.
    event ThreatDeescalated(
        address indexed agent,
        ThreatLevel fromLevel,
        ThreatLevel toLevel
    );

    /// @notice Emitted when an agent is auto-frozen at CRITICAL level.
    /// @param agent      The agent that was automatically frozen.
    /// @param violations The violation count that triggered the freeze.
    event AgentAutoFrozen(
        address indexed agent,
        uint256 violations
    );

    /// @notice Emitted when a new violation is recorded for an agent.
    /// @param agent          The agent that violated a policy.
    /// @param violationCount The updated total violation count.
    /// @param currentLevel   The agent's current threat level after recording.
    event ViolationRecorded(
        address indexed agent,
        uint256 violationCount,
        ThreatLevel currentLevel
    );

    /// @notice Emitted when escalation configuration is updated.
    /// @param elevatedThreshold  New threshold for ELEVATED level.
    /// @param highThreshold      New threshold for HIGH level.
    /// @param criticalThreshold  New threshold for CRITICAL level.
    /// @param countingWindow     New counting window in seconds.
    /// @param cooldownDuration   New cooldown duration in seconds.
    event ConfigUpdated(
        uint256 elevatedThreshold,
        uint256 highThreshold,
        uint256 criticalThreshold,
        uint256 countingWindow,
        uint256 cooldownDuration
    );

    /// @notice Emitted when an agent's threat state is manually reset by the owner.
    /// @param agent The agent whose threat state was cleared.
    event ThreatReset(address indexed agent);

    // ──────────────────────────────────────────────
    //  Modifiers
    // ──────────────────────────────────────────────

    modifier onlyAuthorised() {
        require(authorisedCallers[msg.sender], "ThreatMonitor: not authorised");
        _;
    }

    // ──────────────────────────────────────────────
    //  Constructor
    // ──────────────────────────────────────────────

    /**
     * @notice Deploy the ThreatMonitor with initial escalation thresholds.
     * @param _elevatedThreshold  Violations needed to reach ELEVATED.
     * @param _highThreshold      Violations needed to reach HIGH.
     * @param _criticalThreshold  Violations needed to reach CRITICAL (auto-freeze).
     * @param _countingWindow     Time window in seconds for counting violations.
     * @param _cooldownDuration   Seconds with no violations before de-escalation.
     */
    constructor(
        uint256 _elevatedThreshold,
        uint256 _highThreshold,
        uint256 _criticalThreshold,
        uint256 _countingWindow,
        uint256 _cooldownDuration
    ) Ownable(msg.sender) {
        require(_elevatedThreshold > 0, "Elevated threshold must be > 0");
        require(_highThreshold > _elevatedThreshold, "High > elevated required");
        require(_criticalThreshold > _highThreshold, "Critical > high required");
        require(_countingWindow > 0, "Window must be > 0");
        require(_cooldownDuration > 0, "Cooldown must be > 0");

        config = EscalationConfig({
            elevatedThreshold:  _elevatedThreshold,
            highThreshold:      _highThreshold,
            criticalThreshold:  _criticalThreshold,
            countingWindow:     _countingWindow,
            cooldownDuration:   _cooldownDuration
        });
    }

    // ──────────────────────────────────────────────
    //  Admin
    // ──────────────────────────────────────────────

    /**
     * @notice Grant an address permission to record violations.
     * @param _caller The address to authorise.
     */
    function authoriseCaller(address _caller) external onlyOwner {
        authorisedCallers[_caller] = true;
    }

    /**
     * @notice Revoke an address's permission to record violations.
     * @param _caller The address to revoke.
     */
    function revokeCaller(address _caller) external onlyOwner {
        authorisedCallers[_caller] = false;
    }

    /**
     * @notice Set the PolicyEnforcer address for auto-freeze callbacks.
     * @param _enforcer Address of the deployed PolicyEnforcer.
     */
    function setEnforcer(address _enforcer) external onlyOwner {
        require(_enforcer != address(0), "Invalid enforcer address");
        enforcerAddress = _enforcer;
    }

    /**
     * @notice Update all escalation configuration parameters.
     * @param _elevatedThreshold  New threshold for ELEVATED level.
     * @param _highThreshold      New threshold for HIGH level.
     * @param _criticalThreshold  New threshold for CRITICAL (auto-freeze).
     * @param _countingWindow     New counting window in seconds.
     * @param _cooldownDuration   New cooldown duration in seconds.
     */
    function updateConfig(
        uint256 _elevatedThreshold,
        uint256 _highThreshold,
        uint256 _criticalThreshold,
        uint256 _countingWindow,
        uint256 _cooldownDuration
    ) external onlyOwner {
        require(_elevatedThreshold > 0, "Elevated threshold must be > 0");
        require(_highThreshold > _elevatedThreshold, "High > elevated required");
        require(_criticalThreshold > _highThreshold, "Critical > high required");
        require(_countingWindow > 0, "Window must be > 0");
        require(_cooldownDuration > 0, "Cooldown must be > 0");

        config = EscalationConfig({
            elevatedThreshold:  _elevatedThreshold,
            highThreshold:      _highThreshold,
            criticalThreshold:  _criticalThreshold,
            countingWindow:     _countingWindow,
            cooldownDuration:   _cooldownDuration
        });

        emit ConfigUpdated(
            _elevatedThreshold,
            _highThreshold,
            _criticalThreshold,
            _countingWindow,
            _cooldownDuration
        );
    }

    /**
     * @notice Manually reset an agent's threat state to NORMAL.
     * @dev Use after investigating a false positive or after remediation.
     * @param _agent The agent address to reset.
     */
    function resetThreat(address _agent) external onlyOwner {
        delete threats[_agent];
        emit ThreatReset(_agent);
    }

    // ──────────────────────────────────────────────
    //  Core: Record Violation & Escalate
    // ──────────────────────────────────────────────

    /**
     * @notice Record a policy violation for an agent and escalate the
     *         threat level if thresholds are exceeded.
     * @dev Called by PolicyEnforcer after a BLOCK decision. The function
     *      first applies any pending cooldown de-escalation, then records
     *      the new violation, and finally checks escalation thresholds.
     *      At CRITICAL level, attempts to auto-freeze the agent via the
     *      PolicyEnforcer callback.
     * @param _agent The agent that committed the violation.
     * @return newLevel The agent's threat level after this violation.
     */
    function recordViolation(address _agent)
        external
        onlyAuthorised
        returns (ThreatLevel newLevel)
    {
        AgentThreat storage threat = threats[_agent];

        // ── Apply cooldown de-escalation first ──
        _applyCooldown(_agent);

        // ── Reset window if expired ──
        if (
            threat.windowStart == 0 ||
            block.timestamp >= threat.windowStart + config.countingWindow
        ) {
            threat.windowStart = block.timestamp;
            threat.violationCount = 0;
        }

        // ── Record the violation ──
        threat.violationCount += 1;
        threat.lastViolationTime = block.timestamp;

        // ── Check escalation thresholds ──
        ThreatLevel previousLevel = threat.level;

        if (threat.violationCount >= config.criticalThreshold && threat.level < ThreatLevel.CRITICAL) {
            threat.level = ThreatLevel.CRITICAL;
            threat.escalatedAt = block.timestamp;
            totalEscalations++;

            emit ThreatEscalated(_agent, previousLevel, ThreatLevel.CRITICAL, threat.violationCount);

            // Auto-freeze the agent via PolicyEnforcer
            _tryAutoFreeze(_agent);
        } else if (threat.violationCount >= config.highThreshold && threat.level < ThreatLevel.HIGH) {
            threat.level = ThreatLevel.HIGH;
            threat.escalatedAt = block.timestamp;
            totalEscalations++;

            emit ThreatEscalated(_agent, previousLevel, ThreatLevel.HIGH, threat.violationCount);
        } else if (threat.violationCount >= config.elevatedThreshold && threat.level < ThreatLevel.ELEVATED) {
            threat.level = ThreatLevel.ELEVATED;
            threat.escalatedAt = block.timestamp;
            totalEscalations++;

            emit ThreatEscalated(_agent, previousLevel, ThreatLevel.ELEVATED, threat.violationCount);
        }

        emit ViolationRecorded(_agent, threat.violationCount, threat.level);

        return threat.level;
    }

    // ──────────────────────────────────────────────
    //  Read helpers
    // ──────────────────────────────────────────────

    /**
     * @notice Get the current threat level for an agent, accounting for
     *         any pending cooldown de-escalation.
     * @param _agent The agent to query.
     * @return level The effective threat level.
     */
    function getThreatLevel(address _agent)
        external
        view
        returns (ThreatLevel level)
    {
        AgentThreat storage threat = threats[_agent];
        level = threat.level;

        // Calculate cooldown-adjusted level (read-only)
        if (
            level != ThreatLevel.NORMAL &&
            threat.lastViolationTime > 0 &&
            block.timestamp >= threat.lastViolationTime + config.cooldownDuration
        ) {
            uint256 elapsed = block.timestamp - threat.lastViolationTime;
            uint256 steps = elapsed / config.cooldownDuration;

            if (steps >= uint256(level)) {
                return ThreatLevel.NORMAL;
            }
            return ThreatLevel(uint256(level) - steps);
        }
    }

    /**
     * @notice Get the full threat state for an agent.
     * @param _agent The agent to query.
     * @return level             Current stored threat level.
     * @return violationCount    Violations in the current window.
     * @return lastViolationTime Timestamp of the most recent violation.
     * @return escalatedAt       When the current level was reached.
     * @return cooldownRemaining Seconds until next de-escalation step (0 if in cooldown).
     */
    function getAgentThreatInfo(address _agent)
        external
        view
        returns (
            ThreatLevel level,
            uint256 violationCount,
            uint256 lastViolationTime,
            uint256 escalatedAt,
            uint256 cooldownRemaining
        )
    {
        AgentThreat storage threat = threats[_agent];
        level = threat.level;
        violationCount = threat.violationCount;
        lastViolationTime = threat.lastViolationTime;
        escalatedAt = threat.escalatedAt;

        if (
            threat.lastViolationTime > 0 &&
            block.timestamp < threat.lastViolationTime + config.cooldownDuration
        ) {
            cooldownRemaining =
                (threat.lastViolationTime + config.cooldownDuration) - block.timestamp;
        }
    }

    // ──────────────────────────────────────────────
    //  Internal helpers
    // ──────────────────────────────────────────────

    /**
     * @dev Apply cooldown-based de-escalation. For each full cooldown
     *      period elapsed since the last violation, the threat level
     *      drops by one step, allowing recovery from false positives.
     * @param _agent The agent whose cooldown to process.
     */
    function _applyCooldown(address _agent) internal {
        AgentThreat storage threat = threats[_agent];

        if (
            threat.level == ThreatLevel.NORMAL ||
            threat.lastViolationTime == 0
        ) {
            return;
        }

        if (block.timestamp >= threat.lastViolationTime + config.cooldownDuration) {
            uint256 elapsed = block.timestamp - threat.lastViolationTime;
            uint256 steps = elapsed / config.cooldownDuration;

            ThreatLevel previousLevel = threat.level;
            uint256 currentLevelNum = uint256(threat.level);

            if (steps >= currentLevelNum) {
                threat.level = ThreatLevel.NORMAL;
            } else {
                threat.level = ThreatLevel(currentLevelNum - steps);
            }

            if (threat.level != previousLevel) {
                totalDeescalations++;
                emit ThreatDeescalated(_agent, previousLevel, threat.level);
            }

            // Reset violation count on de-escalation
            threat.violationCount = 0;
            threat.windowStart = block.timestamp;
        }
    }

    /**
     * @dev Attempt to auto-freeze an agent through the PolicyEnforcer.
     *      Uses a low-level call to avoid reverting if the enforcer
     *      rejects the freeze (e.g. agent is already frozen).
     * @param _agent The agent to freeze.
     */
    function _tryAutoFreeze(address _agent) internal {
        if (enforcerAddress == address(0)) return;

        totalAutoFreezes++;

        // Call PolicyEnforcer.freezeAgent(_agent, reason)
        // Using low-level call so we don't revert if it fails
        // (e.g. agent already frozen)
        (bool success, ) = enforcerAddress.call(
            abi.encodeWithSignature(
                "freezeAgent(address,string)",
                _agent,
                "Auto-frozen by ThreatMonitor: CRITICAL threat level reached"
            )
        );

        if (success) {
            emit AgentAutoFrozen(_agent, threats[_agent].violationCount);
        }
    }
}
