// SPDX-License-Identifier: MIT
pragma solidity ^0.8.26;

import "@openzeppelin/contracts/access/Ownable.sol";

/**
 * @title PDRLogger  (Policy Decision Record Logger)
 * @author Zaid Nilawfer — ChainGuard Framework
 * @notice Immutable, append-only audit log of every policy-enforcement
 *         decision.  Each record stores the agent, action, target,
 *         prompt hash, decision, matched rule, classifier score, and a
 *         human-readable reason.
 *
 *         Only authorised callers (the PolicyEnforcer contract) may
 *         write records.
 */
contract PDRLogger is Ownable {
    // ──────────────────────────────────────────────
    //  Types
    // ──────────────────────────────────────────────
    /// @notice A single Policy Decision Record, capturing every detail of
    ///         an enforcement decision for auditability and research analysis.
    struct PDR {
        uint256 id;              /// @dev Sequential record index.
        address agent;           /// @dev The AI agent whose action was validated.
        string  actionType;      /// @dev Human-readable action label (e.g. "swap", "transfer").
        address target;          /// @dev Target DeFi contract address.
        bytes32 promptHash;      /// @dev Keccak-256 hash of the original prompt for integrity.
        uint8   decision;        /// @dev Enforcement outcome: 0 = ALLOW, 1 = BLOCK, 2 = WARN.
        uint256 matchedRuleId;   /// @dev ID of the matched PolicyRegistry rule (0 if none).
        uint256 classifierScore; /// @dev ML classifier confidence score (0-100, 0 if unused).
        string  reason;          /// @dev Human-readable explanation of the decision.
        uint256 timestamp;       /// @dev Block timestamp when the decision was recorded.
        uint256 blockNumber;     /// @dev Block number for chronological ordering.
    }

    // ──────────────────────────────────────────────
    //  State
    // ──────────────────────────────────────────────
    /// @notice Append-only array of all policy decision records.
    PDR[] public records;

    /// @notice Addresses permitted to write records (typically the PolicyEnforcer).
    mapping(address => bool) public authorisedCallers;

    // ──────────────────────────────────────────────
    //  Events
    // ──────────────────────────────────────────────
    /// @notice Emitted for every policy decision appended to the log.
    /// @param recordId Sequential ID of the new record.
    /// @param agent    The AI agent address whose action was evaluated.
    /// @param decision Enforcement outcome (0 = ALLOW, 1 = BLOCK, 2 = WARN).
    /// @param reason   Human-readable explanation of the decision.
    event DecisionLogged(
        uint256 indexed recordId,
        address indexed agent,
        uint8   decision,
        string  reason
    );

    /// @notice Emitted when a new caller is granted write access.
    /// @param caller The address that was authorised.
    event CallerAuthorised(address indexed caller);

    /// @notice Emitted when a caller's write access is revoked.
    /// @param caller The address that was revoked.
    event CallerRevoked(address indexed caller);

    // ──────────────────────────────────────────────
    //  Modifiers
    // ──────────────────────────────────────────────
    modifier onlyAuthorised() {
        require(authorisedCallers[msg.sender], "PDRLogger: not authorised");
        _;
    }

    // ──────────────────────────────────────────────
    //  Constructor
    // ──────────────────────────────────────────────
    constructor() Ownable(msg.sender) {}

    // ──────────────────────────────────────────────
    //  Admin
    // ──────────────────────────────────────────────

    /**
     * @notice Grant an address permission to append records.
     * @dev Typically called once after deployment to authorise the
     *      PolicyEnforcer contract.
     * @param _caller The address to authorise.
     */
    function authoriseCaller(address _caller) external onlyOwner {
        authorisedCallers[_caller] = true;
        emit CallerAuthorised(_caller);
    }

    /**
     * @notice Revoke an address's permission to append records.
     * @param _caller The address to revoke.
     */
    function revokeCaller(address _caller) external onlyOwner {
        authorisedCallers[_caller] = false;
        emit CallerRevoked(_caller);
    }

    // ──────────────────────────────────────────────
    //  Logging
    // ──────────────────────────────────────────────

    /**
     * @notice Append a Policy Decision Record to the immutable log.
     * @dev Called by PolicyEnforcer after every validation. The record
     *      captures the full enforcement context for post-hoc analysis
     *      and research evaluation.
     * @param _agent           The AI agent whose action was validated.
     * @param _actionType      Human-readable label (e.g. "swap", "transfer").
     * @param _target          Target DeFi contract address.
     * @param _promptHash      Keccak-256 hash of the original prompt.
     * @param _decision        Enforcement outcome (0 = ALLOW, 1 = BLOCK, 2 = WARN).
     * @param _matchedRuleId   PolicyRegistry rule ID that triggered (0 if none).
     * @param _classifierScore ML classifier confidence score (0-100, 0 if unused).
     * @param _reason          Human-readable explanation of the decision.
     * @return recordId        Sequential index of the new record.
     */
    function logDecision(
        address _agent,
        string calldata _actionType,
        address _target,
        bytes32 _promptHash,
        uint8   _decision,
        uint256 _matchedRuleId,
        uint256 _classifierScore,
        string calldata _reason
    ) external onlyAuthorised returns (uint256 recordId) {
        recordId = records.length;
        records.push(PDR({
            id: recordId,
            agent: _agent,
            actionType: _actionType,
            target: _target,
            promptHash: _promptHash,
            decision: _decision,
            matchedRuleId: _matchedRuleId,
            classifierScore: _classifierScore,
            reason: _reason,
            timestamp: block.timestamp,
            blockNumber: block.number
        }));

        emit DecisionLogged(recordId, _agent, _decision, _reason);
    }

    // ──────────────────────────────────────────────
    //  Read helpers
    // ──────────────────────────────────────────────

    /**
     * @notice Return the total number of records in the log.
     * @return The length of the `records` array.
     */
    function getRecordCount() external view returns (uint256) {
        return records.length;
    }

    /**
     * @notice Retrieve a single record by its sequential index.
     * @param _id The record index to look up.
     * @return The full `PDR` struct for that index.
     */
    function getRecord(uint256 _id) external view returns (PDR memory) {
        require(_id < records.length, "Record does not exist");
        return records[_id];
    }

    /**
     * @notice Return the last `_count` records in reverse chronological order.
     * @dev Useful for dashboard display and recent-activity queries.
     *      If `_count` exceeds the total record count, all records are returned.
     * @param _count Maximum number of records to retrieve.
     * @return An array of `PDR` structs, most-recent first.
     */
    function getRecentRecords(uint256 _count)
        external
        view
        returns (PDR[] memory)
    {
        uint256 total = records.length;
        if (_count > total) _count = total;

        PDR[] memory recent = new PDR[](_count);
        for (uint256 i = 0; i < _count; i++) {
            recent[i] = records[total - 1 - i];
        }
        return recent;
    }
}
