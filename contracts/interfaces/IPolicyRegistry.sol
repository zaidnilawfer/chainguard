// SPDX-License-Identifier: MIT
pragma solidity ^0.8.26;

/**
 * @title IPolicyRegistry
 * @author Zaid Nilawfer — ChainGuard Framework
 * @notice Interface for the on-chain prompt-injection detection rule store.
 *         Consumers (e.g. PolicyEnforcer) depend on this interface rather
 *         than the concrete PolicyRegistry, enabling upgradeable and
 *         pluggable rule stores without redeploying the enforcer.
 */
interface IPolicyRegistry {
    // ── Types ──────────────────────────────────────

    /// @notice Severity levels controlling enforcement response.
    enum Severity { LOW, MEDIUM, HIGH, CRITICAL }

    /// @notice A prompt-injection detection rule stored on-chain.
    struct Rule {
        uint256  id;
        string   pattern;
        Severity severity;
        bool     active;
        uint256  createdAt;
    }

    // ── Events ─────────────────────────────────────

    event RuleAdded(uint256 indexed ruleId, string pattern, Severity severity);
    event RuleToggled(uint256 indexed ruleId, bool active);
    event RuleRemoved(uint256 indexed ruleId);

    // ── Write ──────────────────────────────────────

    /// @notice Add a new detection rule.
    function addRule(string calldata _pattern, Severity _severity)
        external returns (uint256 ruleId);

    /// @notice Toggle a rule on or off.
    function toggleRule(uint256 _ruleId, bool _active) external;

    /// @notice Permanently remove a rule.
    function removeRule(uint256 _ruleId) external;

    // ── Read ───────────────────────────────────────

    /// @notice Total rule IDs ever created (includes removed).
    function getRuleCount() external view returns (uint256);

    /// @notice Return all currently active rules.
    function getActiveRules() external view returns (Rule[] memory);

    /// @notice Return a single rule by ID.
    function getRule(uint256 _ruleId) external view returns (Rule memory);
}
