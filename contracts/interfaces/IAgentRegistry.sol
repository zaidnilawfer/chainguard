// SPDX-License-Identifier: MIT
pragma solidity ^0.8.26;

/**
 * @title IAgentRegistry
 * @author Zaid Nilawfer — ChainGuard Framework
 * @notice Interface for on-chain AI agent identity and lifecycle management.
 *         Provides the stable API consumed by PolicyEnforcer to verify agent
 *         registration, check status, enforce per-agent value caps, and
 *         record validated actions.
 *
 *         Separating the interface from the implementation enables:
 *           - Upgradeable registry storage behind a proxy
 *           - Alternative identity providers (e.g. DID-based)
 *           - Easier unit-test mocking
 */
interface IAgentRegistry {
    // ── Types ──────────────────────────────────────

    /// @notice Lifecycle states for a registered agent.
    enum AgentStatus { PENDING, ACTIVE, SUSPENDED, DEREGISTERED }

    /// @notice On-chain identity record for an AI agent.
    struct AgentInfo {
        address     agentAddress;
        string      name;
        address     operator;
        AgentStatus status;
        uint256     maxTxValue;
        uint256     registeredAt;
        uint256     lastStatusChange;
        uint256     totalActions;
    }

    // ── Events ─────────────────────────────────────

    event AgentRegistered(
        address indexed agent,
        string  name,
        address indexed operator,
        uint256 maxTxValue
    );
    event AgentStatusChanged(
        address indexed agent,
        AgentStatus fromStatus,
        AgentStatus toStatus
    );
    event AgentMaxValueUpdated(
        address indexed agent,
        uint256 oldMaxValue,
        uint256 newMaxValue
    );
    event AgentOperatorChanged(
        address indexed agent,
        address indexed oldOperator,
        address indexed newOperator
    );
    event AgentActionRecorded(
        address indexed agent,
        uint256 totalActions
    );

    // ── Write ──────────────────────────────────────

    /// @notice Register a new AI agent.
    function registerAgent(
        address _agent,
        string calldata _name,
        address _operator,
        uint256 _maxTxValue
    ) external;

    /// @notice Activate a PENDING or SUSPENDED agent.
    function activateAgent(address _agent) external;

    /// @notice Suspend an ACTIVE agent.
    function suspendAgent(address _agent) external;

    /// @notice Permanently deregister an agent.
    function deregisterAgent(address _agent) external;

    /// @notice Update an agent's per-transaction value cap.
    function updateMaxTxValue(address _agent, uint256 _maxTxValue) external;

    /// @notice Reassign an agent to a different operator.
    function changeOperator(address _agent, address _newOperator) external;

    /// @notice Increment the agent's validated action counter.
    function recordAction(address _agent) external;

    // ── Read ───────────────────────────────────────

    /// @notice Whether the address is a registered agent (any status).
    function isRegistered(address _agent) external view returns (bool);

    /// @notice Whether the agent is registered and ACTIVE.
    function isActive(address _agent) external view returns (bool);

    /// @notice Get the full identity record for an agent.
    function getAgentInfo(address _agent)
        external view returns (AgentInfo memory info);

    /// @notice Check whether a value exceeds the agent's per-tx cap.
    function checkValueCap(address _agent, uint256 _value)
        external view returns (bool exceeded, uint256 maxAllowed);

    /// @notice Get all agents under an operator (all statuses).
    function getOperatorAgents(address _operator)
        external view returns (address[] memory);

    /// @notice Count of ACTIVE agents under an operator.
    function getOperatorActiveCount(address _operator)
        external view returns (uint256 count);

    /// @notice Total agents ever registered.
    function getAgentCount() external view returns (uint256);

    /// @notice All currently ACTIVE agent addresses.
    function getActiveAgents()
        external view returns (address[] memory activeAgents);
}
