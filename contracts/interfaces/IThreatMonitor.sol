// SPDX-License-Identifier: MIT
pragma solidity ^0.8.26;

/**
 * @title IThreatMonitor
 * @author Zaid Nilawfer — ChainGuard Framework
 * @notice Interface for the automated threat-level escalation system.
 *         Tracks cumulative policy violations per agent and progressively
 *         escalates from advisory warnings through to automatic agent
 *         freezing at CRITICAL level.
 *
 *         The interface decouples the PolicyEnforcer's violation-reporting
 *         call from the escalation logic, allowing alternative escalation
 *         strategies (e.g. ML-based, multi-factor) to be substituted.
 */
interface IThreatMonitor {
    // ── Types ──────────────────────────────────────

    /// @notice Progressive threat levels for agent risk assessment.
    enum ThreatLevel { NORMAL, ELEVATED, HIGH, CRITICAL }

    /// @notice Per-agent threat state.
    struct AgentThreat {
        ThreatLevel level;
        uint256     violationCount;
        uint256     lastViolationTime;
        uint256     escalatedAt;
        uint256     windowStart;
    }

    /// @notice Thresholds governing threat-level transitions.
    struct EscalationConfig {
        uint256 elevatedThreshold;
        uint256 highThreshold;
        uint256 criticalThreshold;
        uint256 countingWindow;
        uint256 cooldownDuration;
    }

    // ── Events ─────────────────────────────────────

    event ThreatEscalated(
        address indexed agent,
        ThreatLevel fromLevel,
        ThreatLevel toLevel,
        uint256 violations
    );
    event ThreatDeescalated(
        address indexed agent,
        ThreatLevel fromLevel,
        ThreatLevel toLevel
    );
    event AgentAutoFrozen(address indexed agent, uint256 violations);
    event ViolationRecorded(
        address indexed agent,
        uint256 violationCount,
        ThreatLevel currentLevel
    );

    // ── Write ──────────────────────────────────────

    /// @notice Record a policy violation and escalate if thresholds are met.
    function recordViolation(address _agent)
        external returns (ThreatLevel newLevel);

    /// @notice Manually reset an agent's threat state to NORMAL.
    function resetThreat(address _agent) external;

    // ── Read ───────────────────────────────────────

    /// @notice Get the current threat level, accounting for cooldown decay.
    function getThreatLevel(address _agent)
        external view returns (ThreatLevel level);

    /// @notice Get the full threat state for an agent.
    function getAgentThreatInfo(address _agent)
        external view returns (
            ThreatLevel level,
            uint256 violationCount,
            uint256 lastViolationTime,
            uint256 escalatedAt,
            uint256 cooldownRemaining
        );
}
