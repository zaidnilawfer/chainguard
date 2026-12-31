// SPDX-License-Identifier: MIT
pragma solidity ^0.8.26;

/**
 * @title ISessionTracker
 * @author Zaid Nilawfer — ChainGuard Framework
 * @notice Interface for the stateful session-aware behaviour tracker.
 *         This is ChainGuard's key research differentiator — unlike
 *         stateless per-transaction frameworks (e.g. PACE), the
 *         SessionTracker accumulates value, rate, and approval metrics
 *         across sliding windows to detect multi-step attacks.
 *
 *         The interface allows the PolicyEnforcer to depend on a stable
 *         API, enabling alternative tracker implementations (e.g. with
 *         different windowing strategies) to be swapped in without
 *         redeploying the enforcer.
 */
interface ISessionTracker {
    // ── Types ──────────────────────────────────────

    /// @notice Sliding window state for a single agent.
    struct SessionWindow {
        uint256 windowStart;
        uint256 cumulativeValue;
        uint256 txCount;
        uint256 approvalCount;
    }

    /// @notice Configurable thresholds for session-aware enforcement.
    struct SessionLimits {
        uint256 windowDuration;
        uint256 maxValuePerWindow;
        uint256 maxTxPerWindow;
        uint256 maxApprovalsPerWindow;
        uint256 maxApprovalPerSpender;
    }

    /// @notice Categories of session-level violations.
    enum ViolationType {
        NONE,
        VALUE_EXCEEDED,
        RATE_EXCEEDED,
        APPROVAL_ACCUMULATION,
        SPENDER_APPROVAL_EXCEEDED
    }

    /// @notice Result of a session check: whether a limit was breached
    ///         and which counter triggered it.
    struct SessionCheckResult {
        bool          violated;
        ViolationType violationType;
        uint256       currentValue;
        uint256       limitValue;
    }

    // ── Events ─────────────────────────────────────

    event SessionWindowReset(address indexed agent, uint256 newWindowStart);
    event TransactionRecorded(
        address indexed agent,
        uint256 value,
        bool    isApproval,
        address spender
    );
    event SessionViolation(
        address indexed agent,
        ViolationType   violationType,
        uint256         currentValue,
        uint256         limitValue
    );

    // ── Write ──────────────────────────────────────

    /// @notice Record a transaction and check session limits atomically.
    function recordAndCheck(
        address _agent,
        uint256 _value,
        bool    _isApproval,
        address _spender
    ) external returns (SessionCheckResult memory result);

    // ── Read ───────────────────────────────────────

    /// @notice Read-only session limit check without recording.
    function checkSession(address _agent)
        external view returns (SessionCheckResult memory result);

    /// @notice Get the current sliding window data for an agent.
    function getSession(address _agent)
        external view returns (
            uint256 windowStart,
            uint256 cumulativeValue,
            uint256 txCount,
            uint256 approvalCount,
            uint256 windowRemaining
        );

    /// @notice Get approval count for a specific agent-spender pair.
    function getSpenderApprovals(address _agent, address _spender)
        external view returns (uint256);
}
