// SPDX-License-Identifier: MIT
pragma solidity ^0.8.26;

/**
 * @title IPolicyEnforcer
 * @author Zaid Nilawfer — ChainGuard Framework
 * @notice Interface for the core policy enforcement engine.
 *         Defines the two validation entry points that AI-agent middleware
 *         calls before executing any on-chain action:
 *
 *           - `validateAction` — per-transaction keyword/ML checks (Config B/D)
 *           - `validateActionWithSession` — adds cumulative session-aware
 *             checks on top (Config C), the key research contribution.
 *
 *         External integrators and agent SDKs depend on this interface,
 *         allowing the enforcement implementation to be upgraded or
 *         customised without breaking downstream consumers.
 */
interface IPolicyEnforcer {
    // ── Types ──────────────────────────────────────

    /// @notice Possible enforcement outcomes.
    enum Decision { ALLOW, BLOCK, WARN }

    /// @notice Full result of a validation check.
    struct ValidationResult {
        Decision decision;
        uint256  matchedRuleId;
        uint256  classifierScore;
        string   reason;
    }

    // ── Events ─────────────────────────────────────

    event ActionValidated(
        address indexed agent,
        Decision decision,
        uint256 matchedRuleId,
        uint256 classifierScore,
        string  reason
    );

    event AgentFrozen(address indexed agent, string reason);
    event AgentUnfrozen(address indexed agent);
    event AgentCheckBlocked(address indexed agent, string reason);
    event EmergencyPaused(address indexed by);
    event EmergencyUnpaused(address indexed by);

    // ── Validation ─────────────────────────────────

    /// @notice Per-transaction validation (keyword + ML checks).
    function validateAction(
        address _agent,
        string  calldata _actionType,
        address _target,
        bytes32 _promptHash,
        string  calldata _matchedKeywords,
        uint256 _classifierScore
    ) external returns (ValidationResult memory result);

    /// @notice Session-aware validation (keyword + ML + cumulative checks).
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
    ) external returns (ValidationResult memory result);

    // ── Emergency Controls ─────────────────────────

    /// @notice Freeze a specific agent immediately.
    function freezeAgent(address _agent, string calldata _reason) external;

    /// @notice Unfreeze a previously frozen agent.
    function unfreezeAgent(address _agent) external;

    /// @notice Pause the entire enforcement system.
    function emergencyPause() external;

    /// @notice Unpause the system after an emergency.
    function emergencyUnpause() external;

    // ── Read ───────────────────────────────────────

    /// @notice Whether an agent is currently frozen.
    function frozenAgents(address _agent) external view returns (bool);

    /// @notice Total validation calls processed.
    function totalChecks() external view returns (uint256);

    /// @notice Total actions blocked.
    function totalBlocks() external view returns (uint256);

    /// @notice Blocks triggered by session-aware checks.
    function totalSessionBlocks() external view returns (uint256);
}
