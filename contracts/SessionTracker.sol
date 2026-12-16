// SPDX-License-Identifier: MIT
pragma solidity ^0.8.26;

import "@openzeppelin/contracts/access/Ownable.sol";
import "@openzeppelin/contracts/utils/ReentrancyGuard.sol";

/**
 * @title SessionTracker
 * @author Zaid Nilawfer — ChainGuard Framework
 * @notice Tracks cumulative AI-agent transaction behaviour within sliding
 *         time windows.  Unlike per-transaction policy checks (e.g. PACE),
 *         SessionTracker performs *stateful* session-aware analysis that
 *         detects multi-step attacks where each individual transaction
 *         appears benign but the aggregate behaviour is malicious.
 *
 *         Three dimensions are tracked per agent:
 *           1. **Value accumulation** — total ETH/token value transferred
 *              within a configurable sliding window.
 *           2. **Approval accumulation** — number of ERC-20 `approve()`
 *              calls per spender, catching unlimited-approval attacks that
 *              spread across many small prompts.
 *           3. **Transaction rate** — raw transaction count per window,
 *              detecting rapid-fire micro-transactions designed to stay
 *              below per-transaction thresholds.
 *
 *         Only authorised callers (the PolicyEnforcer contract) may record
 *         transactions or query session state.
 *
 *         **Security**: inherits OpenZeppelin's `ReentrancyGuard` to protect
 *         the state-modifying `recordAndCheck` function from reentrancy
 *         attacks that could manipulate cumulative counters.
 */
contract SessionTracker is Ownable, ReentrancyGuard {
    // ──────────────────────────────────────────────
    //  Types
    // ──────────────────────────────────────────────

    struct SessionWindow {
        uint256 windowStart;          // timestamp when current window began
        uint256 cumulativeValue;      // total value (wei) in this window
        uint256 txCount;              // transaction count in this window
        uint256 approvalCount;        // total approve() calls in this window
    }

    struct SessionLimits {
        uint256 windowDuration;       // sliding window length in seconds
        uint256 maxValuePerWindow;    // max cumulative value (wei) per window
        uint256 maxTxPerWindow;       // max transactions per window
        uint256 maxApprovalsPerWindow;// max total approve() calls per window
        uint256 maxApprovalPerSpender;// max approve() calls per unique spender
    }

    enum ViolationType {
        NONE,
        VALUE_EXCEEDED,
        RATE_EXCEEDED,
        APPROVAL_ACCUMULATION,
        SPENDER_APPROVAL_EXCEEDED
    }

    struct SessionCheckResult {
        bool         violated;
        ViolationType violationType;
        uint256      currentValue;    // the counter that triggered
        uint256      limitValue;      // the threshold it exceeded
    }

    // ──────────────────────────────────────────────
    //  State
    // ──────────────────────────────────────────────

    /// @notice Per-agent sliding window data (value, tx count, approval count).
    mapping(address => SessionWindow) public sessions;

    /// @notice Per-agent, per-spender approval count within the current window.
    /// @dev Used to detect per-spender unlimited-approval attacks.
    mapping(address => mapping(address => uint256)) public approvalsBySpender;

    /// @notice Internal list of spender addresses per agent, used to clear
    ///         `approvalsBySpender` when the window resets.
    mapping(address => address[]) internal _agentSpenders;

    /// @notice Global session limits (configurable by the contract owner).
    SessionLimits public limits;

    /// @notice Addresses permitted to call `recordAndCheck` (typically PolicyEnforcer).
    mapping(address => bool) public authorisedCallers;

    // ──────────────────────────────────────────────
    //  Events
    // ──────────────────────────────────────────────

    /// @notice Emitted when an agent's sliding window is reset (expired or first use).
    /// @param agent          The agent whose window was reset.
    /// @param newWindowStart The timestamp marking the start of the new window.
    event SessionWindowReset(address indexed agent, uint256 newWindowStart);

    /// @notice Emitted for every transaction recorded against an agent's session.
    /// @param agent      The AI agent address.
    /// @param value      Transaction value in wei.
    /// @param isApproval Whether this transaction is an ERC-20 approve() call.
    /// @param spender    The spender address (zero if not an approval).
    event TransactionRecorded(
        address indexed agent,
        uint256 value,
        bool    isApproval,
        address spender
    );

    /// @notice Emitted when an agent's cumulative behaviour exceeds a session limit.
    /// @param agent         The agent that violated a limit.
    /// @param violationType Which of the four session limits was breached.
    /// @param currentValue  The agent's current counter value.
    /// @param limitValue    The configured threshold that was exceeded.
    event SessionViolation(
        address indexed agent,
        ViolationType   violationType,
        uint256         currentValue,
        uint256         limitValue
    );

    /// @notice Emitted when the owner updates the global session limits.
    /// @param windowDuration  New sliding window length in seconds.
    /// @param maxValue        New max cumulative value per window.
    /// @param maxTx           New max transaction count per window.
    /// @param maxApprovals    New max total approve() calls per window.
    /// @param maxPerSpender   New max approve() calls per spender per window.
    event LimitsUpdated(
        uint256 windowDuration,
        uint256 maxValue,
        uint256 maxTx,
        uint256 maxApprovals,
        uint256 maxPerSpender
    );

    /// @notice Emitted when a new caller is granted recording access.
    /// @param caller The address that was authorised.
    event CallerAuthorised(address indexed caller);

    /// @notice Emitted when a caller's recording access is revoked.
    /// @param caller The address that was revoked.
    event CallerRevoked(address indexed caller);

    // ──────────────────────────────────────────────
    //  Modifiers
    // ──────────────────────────────────────────────

    modifier onlyAuthorised() {
        require(authorisedCallers[msg.sender], "SessionTracker: not authorised");
        _;
    }

    // ──────────────────────────────────────────────
    //  Constructor
    // ──────────────────────────────────────────────

    /**
     * @param _windowDuration       Sliding window length in seconds (e.g. 3600 = 1 hour).
     * @param _maxValuePerWindow    Max cumulative value in wei per window.
     * @param _maxTxPerWindow       Max number of transactions per window.
     * @param _maxApprovalsPerWindow Max total approve() calls per window.
     * @param _maxApprovalPerSpender Max approve() calls for a single spender per window.
     */
    constructor(
        uint256 _windowDuration,
        uint256 _maxValuePerWindow,
        uint256 _maxTxPerWindow,
        uint256 _maxApprovalsPerWindow,
        uint256 _maxApprovalPerSpender
    ) Ownable(msg.sender) {
        require(_windowDuration > 0, "Window must be > 0");
        limits = SessionLimits({
            windowDuration:        _windowDuration,
            maxValuePerWindow:     _maxValuePerWindow,
            maxTxPerWindow:        _maxTxPerWindow,
            maxApprovalsPerWindow: _maxApprovalsPerWindow,
            maxApprovalPerSpender: _maxApprovalPerSpender
        });
    }

    // ──────────────────────────────────────────────
    //  Admin
    // ──────────────────────────────────────────────

    /**
     * @notice Grant an address permission to record transactions.
     * @dev Typically called once to authorise the PolicyEnforcer contract.
     * @param _caller The address to authorise.
     */
    function authoriseCaller(address _caller) external onlyOwner {
        authorisedCallers[_caller] = true;
        emit CallerAuthorised(_caller);
    }

    /**
     * @notice Revoke an address's permission to record transactions.
     * @param _caller The address to revoke.
     */
    function revokeCaller(address _caller) external onlyOwner {
        authorisedCallers[_caller] = false;
        emit CallerRevoked(_caller);
    }

    /**
     * @notice Update all session limits at once.
     * @dev Existing agent windows are not retroactively recalculated; new
     *      limits apply from the next `recordAndCheck` call.
     * @param _windowDuration        New sliding window length in seconds.
     * @param _maxValuePerWindow     New max cumulative value (wei) per window.
     * @param _maxTxPerWindow        New max transactions per window.
     * @param _maxApprovalsPerWindow New max total approve() calls per window.
     * @param _maxApprovalPerSpender New max approve() calls per spender per window.
     */
    function updateLimits(
        uint256 _windowDuration,
        uint256 _maxValuePerWindow,
        uint256 _maxTxPerWindow,
        uint256 _maxApprovalsPerWindow,
        uint256 _maxApprovalPerSpender
    ) external onlyOwner {
        require(_windowDuration > 0, "Window must be > 0");
        limits = SessionLimits({
            windowDuration:        _windowDuration,
            maxValuePerWindow:     _maxValuePerWindow,
            maxTxPerWindow:        _maxTxPerWindow,
            maxApprovalsPerWindow: _maxApprovalsPerWindow,
            maxApprovalPerSpender: _maxApprovalPerSpender
        });
        emit LimitsUpdated(
            _windowDuration,
            _maxValuePerWindow,
            _maxTxPerWindow,
            _maxApprovalsPerWindow,
            _maxApprovalPerSpender
        );
    }

    // ──────────────────────────────────────────────
    //  Core: Record & Check
    // ──────────────────────────────────────────────

    /**
     * @notice Record a transaction and return whether any session limit
     *         is violated.  Called by PolicyEnforcer BEFORE executing the
     *         agent's action.
     * @param _agent      The AI agent's address.
     * @param _value      Transaction value in wei.
     * @param _isApproval Whether this is an ERC-20 approve() call.
     * @param _spender    The spender address (only relevant if _isApproval).
     * @return result      Session check outcome.
     */
    function recordAndCheck(
        address _agent,
        uint256 _value,
        bool    _isApproval,
        address _spender
    ) external onlyAuthorised nonReentrant returns (SessionCheckResult memory result) {
        SessionWindow storage session = sessions[_agent];

        // ── Slide the window if expired ──
        if (
            session.windowStart == 0 ||
            block.timestamp >= session.windowStart + limits.windowDuration
        ) {
            _resetWindow(_agent);
        }

        // ── Record the transaction ──
        session.cumulativeValue += _value;
        session.txCount += 1;

        if (_isApproval) {
            session.approvalCount += 1;
            approvalsBySpender[_agent][_spender] += 1;

            // Track the spender for window reset cleanup
            if (approvalsBySpender[_agent][_spender] == 1) {
                _agentSpenders[_agent].push(_spender);
            }
        }

        emit TransactionRecorded(_agent, _value, _isApproval, _spender);

        // ── Check limits ──
        result = _checkLimits(_agent, _spender, _isApproval);

        if (result.violated) {
            emit SessionViolation(
                _agent,
                result.violationType,
                result.currentValue,
                result.limitValue
            );
        }

        return result;
    }

    /**
     * @notice Read-only check of current session state against limits
     *         without recording a new transaction.
     */
    function checkSession(address _agent)
        external
        view
        returns (SessionCheckResult memory result)
    {
        SessionWindow storage session = sessions[_agent];

        // If window has expired, nothing to report
        if (
            session.windowStart == 0 ||
            block.timestamp >= session.windowStart + limits.windowDuration
        ) {
            return SessionCheckResult({
                violated: false,
                violationType: ViolationType.NONE,
                currentValue: 0,
                limitValue: 0
            });
        }

        return _checkLimits(_agent, address(0), false);
    }

    /**
     * @notice Get the current session window data for an agent.
     */
    function getSession(address _agent)
        external
        view
        returns (
            uint256 windowStart,
            uint256 cumulativeValue,
            uint256 txCount,
            uint256 approvalCount,
            uint256 windowRemaining
        )
    {
        SessionWindow storage session = sessions[_agent];
        windowStart     = session.windowStart;
        cumulativeValue = session.cumulativeValue;
        txCount         = session.txCount;
        approvalCount   = session.approvalCount;

        if (
            session.windowStart > 0 &&
            block.timestamp < session.windowStart + limits.windowDuration
        ) {
            windowRemaining = (session.windowStart + limits.windowDuration) - block.timestamp;
        }
    }

    /**
     * @notice Get the approval count for a specific agent-spender pair
     *         in the current window.
     */
    function getSpenderApprovals(address _agent, address _spender)
        external
        view
        returns (uint256)
    {
        return approvalsBySpender[_agent][_spender];
    }

    // ──────────────────────────────────────────────
    //  Internal helpers
    // ──────────────────────────────────────────────

    /**
     * @dev Reset an agent's sliding window to the current block timestamp,
     *      zeroing all counters and clearing per-spender approval tracking.
     * @param _agent The agent whose window is being reset.
     */
    function _resetWindow(address _agent) internal {
        SessionWindow storage session = sessions[_agent];
        session.windowStart     = block.timestamp;
        session.cumulativeValue = 0;
        session.txCount         = 0;
        session.approvalCount   = 0;

        // Clear per-spender approval counts
        address[] storage spenders = _agentSpenders[_agent];
        for (uint256 i = 0; i < spenders.length; i++) {
            delete approvalsBySpender[_agent][spenders[i]];
        }
        delete _agentSpenders[_agent];

        emit SessionWindowReset(_agent, block.timestamp);
    }

    /**
     * @dev Check all four session limits for an agent and return the first
     *      violation found (priority: value > rate > approvals > per-spender).
     * @param _agent      The agent to check.
     * @param _spender    The spender address (only relevant for per-spender check).
     * @param _isApproval Whether the current transaction is an approve() call.
     * @return result The check outcome, with `violated == true` if any limit is exceeded.
     */
    function _checkLimits(
        address _agent,
        address _spender,
        bool    _isApproval
    ) internal view returns (SessionCheckResult memory result) {
        SessionWindow storage session = sessions[_agent];

        // 1. Value accumulation check
        if (session.cumulativeValue > limits.maxValuePerWindow) {
            return SessionCheckResult({
                violated:      true,
                violationType: ViolationType.VALUE_EXCEEDED,
                currentValue:  session.cumulativeValue,
                limitValue:    limits.maxValuePerWindow
            });
        }

        // 2. Transaction rate check
        if (session.txCount > limits.maxTxPerWindow) {
            return SessionCheckResult({
                violated:      true,
                violationType: ViolationType.RATE_EXCEEDED,
                currentValue:  session.txCount,
                limitValue:    limits.maxTxPerWindow
            });
        }

        // 3. Total approval accumulation check
        if (session.approvalCount > limits.maxApprovalsPerWindow) {
            return SessionCheckResult({
                violated:      true,
                violationType: ViolationType.APPROVAL_ACCUMULATION,
                currentValue:  session.approvalCount,
                limitValue:    limits.maxApprovalsPerWindow
            });
        }

        // 4. Per-spender approval check
        if (_isApproval && approvalsBySpender[_agent][_spender] > limits.maxApprovalPerSpender) {
            return SessionCheckResult({
                violated:      true,
                violationType: ViolationType.SPENDER_APPROVAL_EXCEEDED,
                currentValue:  approvalsBySpender[_agent][_spender],
                limitValue:    limits.maxApprovalPerSpender
            });
        }

        // No violation
        return SessionCheckResult({
            violated:      false,
            violationType: ViolationType.NONE,
            currentValue:  0,
            limitValue:    0
        });
    }
}
