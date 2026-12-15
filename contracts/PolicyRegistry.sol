// SPDX-License-Identifier: MIT
pragma solidity ^0.8.26;

import "@openzeppelin/contracts/access/Ownable.sol";

/**
 * @title PolicyRegistry
 * @author Zaid Nilawfer — ChainGuard Framework
 * @notice Stores prompt-injection detection rules on-chain.
 *         Each rule is a pattern (keyword / regex hint) plus a severity
 *         level.  The PolicyEnforcer reads these rules at validation time.
 */
contract PolicyRegistry is Ownable {
    // ──────────────────────────────────────────────
    //  Types
    // ──────────────────────────────────────────────

    /// @notice Severity levels for detection rules, controlling enforcement response.
    /// @dev LOW and MEDIUM severities produce warnings; HIGH and CRITICAL trigger blocks.
    enum Severity { LOW, MEDIUM, HIGH, CRITICAL }

    /// @notice A prompt-injection detection rule stored on-chain.
    /// @dev Rules are referenced by their `id` throughout the framework.
    struct Rule {
        uint256 id;             /// @dev Unique identifier assigned on creation.
        string  pattern;        /// @dev Keyword or regex hint to match against agent prompts.
        Severity severity;      /// @dev Determines whether a match produces a WARN or BLOCK.
        bool    active;         /// @dev Inactive rules are skipped during enforcement.
        uint256 createdAt;      /// @dev Block timestamp when the rule was registered.
    }

    // ──────────────────────────────────────────────
    //  State
    // ──────────────────────────────────────────────

    /// @notice Auto-incrementing counter for rule IDs.
    uint256 public nextRuleId;

    /// @notice Mapping from rule ID to its Rule struct.
    mapping(uint256 => Rule) public rules;

    /// @notice Ordered list of all rule IDs ever created (including removed ones).
    uint256[] public ruleIds;

    // ──────────────────────────────────────────────
    //  Events
    // ──────────────────────────────────────────────
    /// @notice Emitted when a new detection rule is registered.
    /// @param ruleId   The unique identifier assigned to the new rule.
    /// @param pattern  The keyword or regex hint stored for matching.
    /// @param severity The severity level assigned to this rule.
    event RuleAdded(uint256 indexed ruleId, string pattern, Severity severity);

    /// @notice Emitted when a rule's active state is changed.
    /// @param ruleId The ID of the toggled rule.
    /// @param active The new active state (`true` = enabled).
    event RuleToggled(uint256 indexed ruleId, bool active);

    /// @notice Emitted when a rule is permanently deleted.
    /// @param ruleId The ID of the removed rule.
    event RuleRemoved(uint256 indexed ruleId);

    // ──────────────────────────────────────────────
    //  Constructor
    // ──────────────────────────────────────────────
    constructor() Ownable(msg.sender) {}

    // ──────────────────────────────────────────────
    //  Write functions
    // ──────────────────────────────────────────────

    /**
     * @notice Add a new detection rule.
     * @param _pattern  The keyword / pattern string to match against.
     * @param _severity The severity level if matched.
     * @return ruleId   The ID assigned to the new rule.
     */
    function addRule(string calldata _pattern, Severity _severity)
        external
        onlyOwner
        returns (uint256 ruleId)
    {
        ruleId = nextRuleId++;
        rules[ruleId] = Rule({
            id: ruleId,
            pattern: _pattern,
            severity: _severity,
            active: true,
            createdAt: block.timestamp
        });
        ruleIds.push(ruleId);
        emit RuleAdded(ruleId, _pattern, _severity);
    }

    /**
     * @notice Toggle a rule on or off without deleting it.
     * @dev Inactive rules are skipped by `getActiveRules()` and therefore
     *      ignored during PolicyEnforcer validation.
     * @param _ruleId The ID of the rule to toggle.
     * @param _active `true` to enable, `false` to disable.
     */
    function toggleRule(uint256 _ruleId, bool _active) external onlyOwner {
        require(_ruleId < nextRuleId, "Rule does not exist");
        rules[_ruleId].active = _active;
        emit RuleToggled(_ruleId, _active);
    }

    /**
     * @notice Permanently remove a rule from storage.
     * @dev The rule's ID slot is cleared; the ID remains in `ruleIds` but
     *      `getActiveRules()` will skip it because the struct is zeroed.
     * @param _ruleId The ID of the rule to delete.
     */
    function removeRule(uint256 _ruleId) external onlyOwner {
        require(_ruleId < nextRuleId, "Rule does not exist");
        delete rules[_ruleId];
        emit RuleRemoved(_ruleId);
    }

    // ──────────────────────────────────────────────
    //  Read helpers
    // ──────────────────────────────────────────────

    /**
     * @notice Return the total number of rule IDs ever created.
     * @dev Includes removed and inactive rules. Use `getActiveRules()` for
     *      the currently enforced subset.
     * @return The length of the `ruleIds` array.
     */
    function getRuleCount() external view returns (uint256) {
        return ruleIds.length;
    }

    /**
     * @notice Return all currently active rules.
     * @dev Called by PolicyEnforcer during validation to retrieve the
     *      rule set for keyword matching. Performs two passes: one to
     *      count active rules, one to populate the return array.
     * @return An array of active `Rule` structs (may be empty).
     */
    function getActiveRules() external view returns (Rule[] memory) {
        uint256 count;
        for (uint256 i = 0; i < ruleIds.length; i++) {
            if (rules[ruleIds[i]].active) count++;
        }

        Rule[] memory active = new Rule[](count);
        uint256 idx;
        for (uint256 i = 0; i < ruleIds.length; i++) {
            if (rules[ruleIds[i]].active) {
                active[idx++] = rules[ruleIds[i]];
            }
        }
        return active;
    }

    /**
     * @notice Return a single rule by its ID.
     * @param _ruleId The ID of the rule to retrieve.
     * @return The `Rule` struct (may be zeroed if the rule was removed).
     */
    function getRule(uint256 _ruleId) external view returns (Rule memory) {
        require(_ruleId < nextRuleId, "Rule does not exist");
        return rules[_ruleId];
    }
}
