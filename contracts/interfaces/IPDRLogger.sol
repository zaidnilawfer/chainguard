// SPDX-License-Identifier: MIT
pragma solidity ^0.8.26;

/**
 * @title IPDRLogger
 * @author Zaid Nilawfer — ChainGuard Framework
 * @notice Interface for the immutable Policy Decision Record (PDR) audit log.
 *         Allows the PolicyEnforcer and external consumers to interact with
 *         the logger through a stable API, decoupling the storage
 *         implementation from consumers.
 */
interface IPDRLogger {
    // ── Types ──────────────────────────────────────

    /// @notice A single Policy Decision Record.
    struct PDR {
        uint256 id;
        address agent;
        string  actionType;
        address target;
        bytes32 promptHash;
        uint8   decision;
        uint256 matchedRuleId;
        uint256 classifierScore;
        string  reason;
        uint256 timestamp;
        uint256 blockNumber;
    }

    // ── Events ─────────────────────────────────────

    event DecisionLogged(
        uint256 indexed recordId,
        address indexed agent,
        uint8   decision,
        string  reason
    );

    // ── Write ──────────────────────────────────────

    /// @notice Append a policy decision to the immutable log.
    function logDecision(
        address _agent,
        string calldata _actionType,
        address _target,
        bytes32 _promptHash,
        uint8   _decision,
        uint256 _matchedRuleId,
        uint256 _classifierScore,
        string calldata _reason
    ) external returns (uint256 recordId);

    // ── Read ───────────────────────────────────────

    /// @notice Total number of records in the log.
    function getRecordCount() external view returns (uint256);

    /// @notice Retrieve a record by its sequential index.
    function getRecord(uint256 _id) external view returns (PDR memory);

    /// @notice Return the most recent `_count` records (newest first).
    function getRecentRecords(uint256 _count)
        external view returns (PDR[] memory);
}
