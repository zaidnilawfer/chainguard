// SPDX-License-Identifier: MIT
pragma solidity ^0.8.26;

import "@openzeppelin/contracts/access/Ownable.sol";

/**
 * @title AgentRegistry
 * @author Zaid Nilawfer — ChainGuard Framework
 * @notice On-chain identity and lifecycle management for AI agents
 *         interacting with DeFi protocols.
 *
 *         Existing prompt-injection defence frameworks (e.g. PACE) assume
 *         agents are pre-known and do not manage agent identity on-chain.
 *         AgentRegistry closes this gap by providing:
 *
 *           1. **Registration** — Agents are registered with a human-readable
 *              name, an operator address (the entity responsible for the agent),
 *              and a maximum per-transaction value limit specific to that agent.
 *           2. **Status lifecycle** — Agents transition through defined states
 *              (PENDING → ACTIVE → SUSPENDED → DEREGISTERED), giving operators
 *              and system owners granular control over agent participation.
 *           3. **Operator accountability** — Every agent maps to an operator,
 *              enabling aggregate queries like "how many agents does operator X
 *              have?" and operator-level suspension.
 *           4. **Per-agent value caps** — Each agent can have an individual
 *              maximum transaction value, layered on top of the session-level
 *              limits in SessionTracker for defence in depth.
 *
 *         Only the contract owner (typically the ChainGuard admin) can
 *         register and manage agents. The PolicyEnforcer queries this
 *         contract to verify that an agent is ACTIVE before processing
 *         its transactions.
 */
contract AgentRegistry is Ownable {
    // ──────────────────────────────────────────────
    //  Types
    // ──────────────────────────────────────────────

    /// @notice Lifecycle states an agent can be in.
    enum AgentStatus {
        PENDING,        // Registered but not yet activated
        ACTIVE,         // Fully operational
        SUSPENDED,      // Temporarily disabled (can be reactivated)
        DEREGISTERED    // Permanently removed
    }

    /// @notice On-chain identity record for a registered AI agent.
    struct AgentInfo {
        address         agentAddress;    // The agent's wallet address
        string          name;            // Human-readable identifier
        address         operator;        // Entity responsible for this agent
        AgentStatus     status;          // Current lifecycle state
        uint256         maxTxValue;      // Per-transaction value cap (wei), 0 = no cap
        uint256         registeredAt;    // Block timestamp of registration
        uint256         lastStatusChange;// Block timestamp of last status transition
        uint256         totalActions;    // Cumulative actions validated (updated externally)
    }

    // ──────────────────────────────────────────────
    //  State
    // ──────────────────────────────────────────────

    /// @notice Per-agent identity and configuration data.
    mapping(address => AgentInfo) public agents;

    /// @notice Quick look-up: is this address a registered agent (any status)?
    mapping(address => bool) public isRegistered;

    /// @notice Ordered list of all registered agent addresses (including deregistered).
    address[] public agentList;

    /// @notice Per-operator list of agents they are responsible for.
    mapping(address => address[]) public operatorAgents;

    /// @notice Total number of agents ever registered.
    uint256 public totalRegistered;

    /// @notice Total number of currently ACTIVE agents.
    uint256 public activeCount;

    // ──────────────────────────────────────────────
    //  Events
    // ──────────────────────────────────────────────

    /// @notice Emitted when a new agent is registered.
    /// @param agent      The agent's wallet address.
    /// @param name       Human-readable agent name.
    /// @param operator   The responsible operator address.
    /// @param maxTxValue Per-transaction value cap in wei (0 = unlimited).
    event AgentRegistered(
        address indexed agent,
        string  name,
        address indexed operator,
        uint256 maxTxValue
    );

    /// @notice Emitted when an agent's lifecycle status changes.
    /// @param agent      The agent whose status changed.
    /// @param fromStatus The previous status.
    /// @param toStatus   The new status.
    event AgentStatusChanged(
        address indexed agent,
        AgentStatus fromStatus,
        AgentStatus toStatus
    );

    /// @notice Emitted when an agent's per-transaction value cap is updated.
    /// @param agent       The agent whose cap changed.
    /// @param oldMaxValue The previous cap in wei.
    /// @param newMaxValue The new cap in wei.
    event AgentMaxValueUpdated(
        address indexed agent,
        uint256 oldMaxValue,
        uint256 newMaxValue
    );

    /// @notice Emitted when an agent's operator is reassigned.
    /// @param agent       The agent whose operator changed.
    /// @param oldOperator The previous operator address.
    /// @param newOperator The new operator address.
    event AgentOperatorChanged(
        address indexed agent,
        address indexed oldOperator,
        address indexed newOperator
    );

    /// @notice Emitted when an agent's action counter is incremented.
    /// @param agent       The agent whose counter was updated.
    /// @param totalActions The new total action count.
    event AgentActionRecorded(
        address indexed agent,
        uint256 totalActions
    );

    // ──────────────────────────────────────────────
    //  Modifiers
    // ──────────────────────────────────────────────

    /// @dev Requires the agent to be registered (any status).
    modifier onlyRegistered(address _agent) {
        require(isRegistered[_agent], "AgentRegistry: agent not registered");
        _;
    }

    /// @dev Requires the agent to NOT already be registered.
    modifier notRegistered(address _agent) {
        require(!isRegistered[_agent], "AgentRegistry: agent already registered");
        _;
    }

    // ──────────────────────────────────────────────
    //  Constructor
    // ──────────────────────────────────────────────

    constructor() Ownable(msg.sender) {}

    // ──────────────────────────────────────────────
    //  Registration
    // ──────────────────────────────────────────────

    /**
     * @notice Register a new AI agent with the framework.
     * @dev The agent starts in PENDING status and must be activated
     *      with `activateAgent()` before it can transact.
     * @param _agent      The agent's wallet address.
     * @param _name       A human-readable name for the agent.
     * @param _operator   The address responsible for this agent.
     * @param _maxTxValue Per-transaction value cap in wei (0 = no individual cap).
     */
    function registerAgent(
        address _agent,
        string calldata _name,
        address _operator,
        uint256 _maxTxValue
    ) external onlyOwner notRegistered(_agent) {
        require(_agent != address(0), "AgentRegistry: zero address");
        require(_operator != address(0), "AgentRegistry: zero operator");
        require(bytes(_name).length > 0, "AgentRegistry: empty name");

        agents[_agent] = AgentInfo({
            agentAddress:    _agent,
            name:            _name,
            operator:        _operator,
            status:          AgentStatus.PENDING,
            maxTxValue:      _maxTxValue,
            registeredAt:    block.timestamp,
            lastStatusChange: block.timestamp,
            totalActions:    0
        });

        isRegistered[_agent] = true;
        agentList.push(_agent);
        operatorAgents[_operator].push(_agent);
        totalRegistered++;

        emit AgentRegistered(_agent, _name, _operator, _maxTxValue);
    }

    // ──────────────────────────────────────────────
    //  Status Management
    // ──────────────────────────────────────────────

    /**
     * @notice Activate a PENDING agent, allowing it to transact.
     * @param _agent The agent address to activate.
     */
    function activateAgent(address _agent)
        external
        onlyOwner
        onlyRegistered(_agent)
    {
        AgentInfo storage info = agents[_agent];
        require(
            info.status == AgentStatus.PENDING || info.status == AgentStatus.SUSPENDED,
            "AgentRegistry: can only activate PENDING or SUSPENDED agents"
        );

        AgentStatus oldStatus = info.status;
        info.status = AgentStatus.ACTIVE;
        info.lastStatusChange = block.timestamp;
        activeCount++;

        emit AgentStatusChanged(_agent, oldStatus, AgentStatus.ACTIVE);
    }

    /**
     * @notice Suspend an ACTIVE agent, temporarily disabling it.
     * @dev Suspended agents can be reactivated. Use `deregisterAgent()`
     *      for permanent removal.
     * @param _agent The agent address to suspend.
     */
    function suspendAgent(address _agent)
        external
        onlyOwner
        onlyRegistered(_agent)
    {
        AgentInfo storage info = agents[_agent];
        require(
            info.status == AgentStatus.ACTIVE,
            "AgentRegistry: can only suspend ACTIVE agents"
        );

        info.status = AgentStatus.SUSPENDED;
        info.lastStatusChange = block.timestamp;
        activeCount--;

        emit AgentStatusChanged(_agent, AgentStatus.ACTIVE, AgentStatus.SUSPENDED);
    }

    /**
     * @notice Permanently deregister an agent. This cannot be undone.
     * @param _agent The agent address to deregister.
     */
    function deregisterAgent(address _agent)
        external
        onlyOwner
        onlyRegistered(_agent)
    {
        AgentInfo storage info = agents[_agent];
        require(
            info.status != AgentStatus.DEREGISTERED,
            "AgentRegistry: agent already deregistered"
        );

        AgentStatus oldStatus = info.status;
        if (oldStatus == AgentStatus.ACTIVE) {
            activeCount--;
        }
        info.status = AgentStatus.DEREGISTERED;
        info.lastStatusChange = block.timestamp;

        emit AgentStatusChanged(_agent, oldStatus, AgentStatus.DEREGISTERED);
    }

    // ──────────────────────────────────────────────
    //  Configuration Updates
    // ──────────────────────────────────────────────

    /**
     * @notice Update an agent's per-transaction value cap.
     * @param _agent       The agent to update.
     * @param _maxTxValue  New cap in wei (0 = no individual cap).
     */
    function updateMaxTxValue(address _agent, uint256 _maxTxValue)
        external
        onlyOwner
        onlyRegistered(_agent)
    {
        AgentInfo storage info = agents[_agent];
        uint256 oldValue = info.maxTxValue;
        info.maxTxValue = _maxTxValue;

        emit AgentMaxValueUpdated(_agent, oldValue, _maxTxValue);
    }

    /**
     * @notice Reassign an agent to a different operator.
     * @param _agent       The agent to reassign.
     * @param _newOperator The new operator address.
     */
    function changeOperator(address _agent, address _newOperator)
        external
        onlyOwner
        onlyRegistered(_agent)
    {
        require(_newOperator != address(0), "AgentRegistry: zero operator");

        AgentInfo storage info = agents[_agent];
        address oldOperator = info.operator;
        require(oldOperator != _newOperator, "AgentRegistry: same operator");

        info.operator = _newOperator;
        operatorAgents[_newOperator].push(_agent);

        // Note: We don't remove from the old operator's list to save gas.
        // Use getOperatorActiveAgents() for accurate live counts.

        emit AgentOperatorChanged(_agent, oldOperator, _newOperator);
    }

    // ──────────────────────────────────────────────
    //  Action Recording
    // ──────────────────────────────────────────────

    /**
     * @notice Increment an agent's total action counter.
     * @dev Called by PolicyEnforcer after each validated action.
     *      Not access-controlled beyond registration check to allow
     *      integration with multiple enforcement contracts.
     * @param _agent The agent whose counter to increment.
     */
    function recordAction(address _agent)
        external
        onlyRegistered(_agent)
    {
        agents[_agent].totalActions++;
        emit AgentActionRecorded(_agent, agents[_agent].totalActions);
    }

    // ──────────────────────────────────────────────
    //  Read Helpers
    // ──────────────────────────────────────────────

    /**
     * @notice Check whether an agent is currently ACTIVE.
     * @param _agent The agent to query.
     * @return True if the agent is registered and ACTIVE.
     */
    function isActive(address _agent) external view returns (bool) {
        return isRegistered[_agent] && agents[_agent].status == AgentStatus.ACTIVE;
    }

    /**
     * @notice Get the full identity record for an agent.
     * @param _agent The agent to query.
     * @return info The AgentInfo struct.
     */
    function getAgentInfo(address _agent)
        external
        view
        onlyRegistered(_agent)
        returns (AgentInfo memory info)
    {
        return agents[_agent];
    }

    /**
     * @notice Check whether a transaction value exceeds the agent's cap.
     * @param _agent The agent initiating the transaction.
     * @param _value The proposed transaction value in wei.
     * @return exceeded True if the value exceeds the agent's maxTxValue.
     * @return maxAllowed The agent's maxTxValue (0 means no cap).
     */
    function checkValueCap(address _agent, uint256 _value)
        external
        view
        returns (bool exceeded, uint256 maxAllowed)
    {
        if (!isRegistered[_agent]) {
            return (true, 0); // Unregistered agents are always over cap
        }

        AgentInfo storage info = agents[_agent];
        maxAllowed = info.maxTxValue;

        if (maxAllowed == 0) {
            return (false, 0); // No cap set
        }

        return (_value > maxAllowed, maxAllowed);
    }

    /**
     * @notice Get all agents registered under a given operator.
     * @dev Includes agents in all statuses (PENDING, ACTIVE, SUSPENDED, DEREGISTERED).
     * @param _operator The operator address to query.
     * @return The list of agent addresses under this operator.
     */
    function getOperatorAgents(address _operator)
        external
        view
        returns (address[] memory)
    {
        return operatorAgents[_operator];
    }

    /**
     * @notice Get the count of all agents registered under an operator
     *         that are currently ACTIVE.
     * @param _operator The operator address to query.
     * @return count Number of active agents for this operator.
     */
    function getOperatorActiveCount(address _operator)
        external
        view
        returns (uint256 count)
    {
        address[] storage agentAddrs = operatorAgents[_operator];
        for (uint256 i = 0; i < agentAddrs.length; i++) {
            if (agents[agentAddrs[i]].status == AgentStatus.ACTIVE) {
                count++;
            }
        }
    }

    /**
     * @notice Return the total number of agents ever registered.
     * @return The length of the agent list.
     */
    function getAgentCount() external view returns (uint256) {
        return agentList.length;
    }

    /**
     * @notice Return all currently ACTIVE agent addresses.
     * @return activeAgents Array of addresses with ACTIVE status.
     */
    function getActiveAgents()
        external
        view
        returns (address[] memory activeAgents)
    {
        activeAgents = new address[](activeCount);
        uint256 idx;
        for (uint256 i = 0; i < agentList.length && idx < activeCount; i++) {
            if (agents[agentList[i]].status == AgentStatus.ACTIVE) {
                activeAgents[idx++] = agentList[i];
            }
        }
    }
}
