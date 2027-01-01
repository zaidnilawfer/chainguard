// SPDX-License-Identifier: MIT
pragma solidity ^0.8.26;

import "./IPolicyRegistry.sol";

/**
 * @title IPolicyTemplateRegistry
 * @author Zaid Nilawfer — ChainGuard Framework
 * @notice Interface for the curated policy template store.  Protocol-
 *         specific templates can be discovered by category and deployed
 *         to any PolicyRegistry in a single transaction.
 */
interface IPolicyTemplateRegistry {
    // ── Types ──────────────────────────────────────

    /// @notice Categories of DeFi protocols that templates can target.
    enum ProtocolCategory {
        DEX,
        LENDING,
        VAULT,
        BRIDGE,
        GOVERNANCE,
        GENERAL
    }

    /// @notice A single rule within a template.
    struct TemplateRule {
        string pattern;
        IPolicyRegistry.Severity severity;
        string description;
    }

    /// @notice Metadata for a policy template.
    struct Template {
        uint256 id;
        string name;
        string description;
        ProtocolCategory category;
        uint256 version;
        bool active;
        uint256 ruleCount;
        uint256 createdAt;
        uint256 updatedAt;
        uint256 deploymentCount;
    }

    /// @notice Record of a deployment to a PolicyRegistry.
    struct DeploymentRecord {
        uint256 templateId;
        address registryAddress;
        uint256 deployedAt;
        uint256 rulesDeployed;
        uint256[] ruleIds;
    }

    // ── Events ─────────────────────────────────────

    event TemplateCreated(
        uint256 indexed templateId,
        string name,
        ProtocolCategory indexed category,
        uint256 ruleCount
    );

    event TemplateUpdated(
        uint256 indexed templateId,
        uint256 newVersion,
        uint256 ruleCount
    );

    event TemplateStatusChanged(uint256 indexed templateId, bool active);

    event TemplateDeployed(
        uint256 indexed templateId,
        address indexed registryAddress,
        uint256 rulesDeployed
    );

    // ── Write ──────────────────────────────────────

    function createTemplate(
        string calldata _name,
        string calldata _description,
        ProtocolCategory _category,
        string[] calldata _patterns,
        IPolicyRegistry.Severity[] calldata _severities,
        string[] calldata _descriptions
    ) external returns (uint256 templateId);

    function addRulesToTemplate(
        uint256 _templateId,
        string[] calldata _patterns,
        IPolicyRegistry.Severity[] calldata _severities,
        string[] calldata _descriptions
    ) external;

    function setTemplateActive(uint256 _templateId, bool _active) external;

    // ── Read ───────────────────────────────────────

    function getTemplate(uint256 _templateId) external view returns (Template memory);
    function getTemplateRules(uint256 _templateId) external view returns (TemplateRule[] memory);
    function getTemplateRule(uint256 _templateId, uint256 _ruleIndex) external view returns (TemplateRule memory);
    function getTemplatesByCategory(ProtocolCategory _category) external view returns (uint256[] memory);
    function getDeploymentHistory(uint256 _templateId) external view returns (DeploymentRecord[] memory);
    function getTemplateCount() external view returns (uint256);
    function getCategoryCount(ProtocolCategory _category) external view returns (uint256);
}
