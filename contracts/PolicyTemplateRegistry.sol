// SPDX-License-Identifier: MIT
pragma solidity ^0.8.26;

import "@openzeppelin/contracts/access/Ownable.sol";
import "./PolicyRegistry.sol";

/**
 * @title PolicyTemplateRegistry
 * @author Zaid Nilawfer — ChainGuard Framework
 * @notice Curated, protocol-specific policy templates that can be deployed
 *         to the PolicyRegistry in a single transaction.
 *
 *         While the PolicyRegistry stores individual detection rules,
 *         configuring a complete protection profile for a DeFi protocol
 *         requires domain expertise and careful rule selection.  This
 *         contract bridges that gap by providing ready-made *templates*
 *         — pre-built collections of rules targeting the most common
 *         prompt-injection attack vectors for specific protocol categories:
 *
 *           - **DEX templates** target swap manipulation, slippage abuse,
 *             front-running facilitation, and liquidity drain attacks.
 *           - **Lending templates** target collateral withdrawal, excessive
 *             borrowing, position liquidation, and interest manipulation.
 *           - **Vault templates** target balance draining, unlimited token
 *             approvals, ownership transfer, and fee extraction attacks.
 *
 *         Templates are versioned and can be activated or retired.  When
 *         deployed to a PolicyRegistry, each rule in the template is
 *         added individually, preserving the fine-grained control that
 *         operators need.
 *
 *         **Research motivation**: Existing frameworks require manual rule
 *         configuration, which is error-prone and time-consuming.  Policy
 *         templates demonstrate that ChainGuard is production-ready by
 *         providing battle-tested rule sets that operators can deploy with
 *         a single function call.
 */
contract PolicyTemplateRegistry is Ownable {
    // ──────────────────────────────────────────────
    //  Types
    // ──────────────────────────────────────────────

    /// @notice Categories of DeFi protocols that templates can target.
    enum ProtocolCategory {
        DEX,            // Decentralised exchanges (Uniswap, SushiSwap, etc.)
        LENDING,        // Lending protocols (Aave, Compound, etc.)
        VAULT,          // Yield vaults and aggregators (Yearn, Beefy, etc.)
        BRIDGE,         // Cross-chain bridges
        GOVERNANCE,     // DAO governance and voting
        GENERAL         // Cross-protocol rules applicable everywhere
    }

    /// @notice A single rule within a template, ready for deployment.
    struct TemplateRule {
        string pattern;                     // Detection pattern (keyword/regex hint)
        PolicyRegistry.Severity severity;   // Enforcement severity level
        string description;                 // Human-readable explanation of what this catches
    }

    /// @notice A complete policy template for a specific protocol category.
    struct Template {
        uint256 id;                     // Unique template identifier
        string name;                    // Human-readable template name
        string description;             // What this template protects against
        ProtocolCategory category;      // Target protocol category
        uint256 version;                // Template version (incremented on updates)
        bool active;                    // Whether this template can be deployed
        uint256 ruleCount;              // Number of rules in this template
        uint256 createdAt;              // Block timestamp of creation
        uint256 updatedAt;              // Block timestamp of last update
        uint256 deploymentCount;        // How many times this template has been deployed
    }

    /// @notice Record of a template deployment to a specific PolicyRegistry.
    struct DeploymentRecord {
        uint256 templateId;             // Which template was deployed
        address registryAddress;        // Target PolicyRegistry contract
        uint256 deployedAt;             // Block timestamp of deployment
        uint256 rulesDeployed;          // Number of rules added
        uint256[] ruleIds;              // PolicyRegistry rule IDs created
    }

    // ──────────────────────────────────────────────
    //  State
    // ──────────────────────────────────────────────

    /// @notice Auto-incrementing counter for template IDs.
    uint256 public nextTemplateId;

    /// @notice Mapping from template ID to its metadata.
    mapping(uint256 => Template) public templates;

    /// @notice Mapping from template ID to its ordered list of rules.
    mapping(uint256 => TemplateRule[]) public templateRules;

    /// @notice Mapping from template ID to its deployment history.
    mapping(uint256 => DeploymentRecord[]) internal deploymentHistory;

    /// @notice Templates grouped by protocol category for discovery.
    mapping(ProtocolCategory => uint256[]) public templatesByCategory;

    /// @notice Total number of template deployments across all registries.
    uint256 public totalDeployments;

    // ──────────────────────────────────────────────
    //  Events
    // ──────────────────────────────────────────────

    /// @notice Emitted when a new template is created.
    /// @param templateId Unique identifier of the new template.
    /// @param name       Human-readable name.
    /// @param category   Target protocol category.
    /// @param ruleCount  Number of rules in the template.
    event TemplateCreated(
        uint256 indexed templateId,
        string name,
        ProtocolCategory indexed category,
        uint256 ruleCount
    );

    /// @notice Emitted when a template is updated with new rules.
    /// @param templateId The updated template.
    /// @param newVersion The new version number after the update.
    /// @param ruleCount  Updated rule count.
    event TemplateUpdated(
        uint256 indexed templateId,
        uint256 newVersion,
        uint256 ruleCount
    );

    /// @notice Emitted when a template is activated or deactivated.
    /// @param templateId The template whose status changed.
    /// @param active     New active state.
    event TemplateStatusChanged(
        uint256 indexed templateId,
        bool active
    );

    /// @notice Emitted when a template is deployed to a PolicyRegistry.
    /// @param templateId      The template that was deployed.
    /// @param registryAddress The target PolicyRegistry.
    /// @param rulesDeployed   Number of rules added to the registry.
    event TemplateDeployed(
        uint256 indexed templateId,
        address indexed registryAddress,
        uint256 rulesDeployed
    );

    // ──────────────────────────────────────────────
    //  Constructor
    // ──────────────────────────────────────────────
    constructor() Ownable(msg.sender) {}

    // ──────────────────────────────────────────────
    //  Template management
    // ──────────────────────────────────────────────

    /**
     * @notice Create a new policy template with an initial set of rules.
     * @dev Rules are stored in order and deployed in the same order.
     *      The template starts active and at version 1.
     * @param _name        Human-readable template name.
     * @param _description What this template protects against.
     * @param _category    Target protocol category.
     * @param _patterns    Array of detection patterns for the rules.
     * @param _severities  Array of severity levels (must match _patterns length).
     * @param _descriptions Array of human-readable rule descriptions.
     * @return templateId  The ID assigned to the new template.
     */
    function createTemplate(
        string calldata _name,
        string calldata _description,
        ProtocolCategory _category,
        string[] calldata _patterns,
        PolicyRegistry.Severity[] calldata _severities,
        string[] calldata _descriptions
    ) external onlyOwner returns (uint256 templateId) {
        require(_patterns.length > 0, "Template must have at least one rule");
        require(
            _patterns.length == _severities.length &&
            _patterns.length == _descriptions.length,
            "Array length mismatch"
        );

        templateId = nextTemplateId++;

        templates[templateId] = Template({
            id: templateId,
            name: _name,
            description: _description,
            category: _category,
            version: 1,
            active: true,
            ruleCount: _patterns.length,
            createdAt: block.timestamp,
            updatedAt: block.timestamp,
            deploymentCount: 0
        });

        for (uint256 i = 0; i < _patterns.length; i++) {
            templateRules[templateId].push(TemplateRule({
                pattern: _patterns[i],
                severity: _severities[i],
                description: _descriptions[i]
            }));
        }

        templatesByCategory[_category].push(templateId);

        emit TemplateCreated(templateId, _name, _category, _patterns.length);
    }

    /**
     * @notice Add additional rules to an existing template.
     * @dev Increments the template version and updates the timestamp.
     * @param _templateId   The template to extend.
     * @param _patterns     Array of new detection patterns.
     * @param _severities   Array of severity levels for the new rules.
     * @param _descriptions Array of descriptions for the new rules.
     */
    function addRulesToTemplate(
        uint256 _templateId,
        string[] calldata _patterns,
        PolicyRegistry.Severity[] calldata _severities,
        string[] calldata _descriptions
    ) external onlyOwner {
        require(_templateId < nextTemplateId, "Template does not exist");
        require(_patterns.length > 0, "Must add at least one rule");
        require(
            _patterns.length == _severities.length &&
            _patterns.length == _descriptions.length,
            "Array length mismatch"
        );

        Template storage tmpl = templates[_templateId];

        for (uint256 i = 0; i < _patterns.length; i++) {
            templateRules[_templateId].push(TemplateRule({
                pattern: _patterns[i],
                severity: _severities[i],
                description: _descriptions[i]
            }));
        }

        tmpl.ruleCount += _patterns.length;
        tmpl.version++;
        tmpl.updatedAt = block.timestamp;

        emit TemplateUpdated(_templateId, tmpl.version, tmpl.ruleCount);
    }

    /**
     * @notice Activate or deactivate a template.
     * @dev Deactivated templates cannot be deployed but remain in storage
     *      for historical reference.
     * @param _templateId The template to update.
     * @param _active     `true` to activate, `false` to deactivate.
     */
    function setTemplateActive(uint256 _templateId, bool _active) external onlyOwner {
        require(_templateId < nextTemplateId, "Template does not exist");
        templates[_templateId].active = _active;
        emit TemplateStatusChanged(_templateId, _active);
    }

    // ──────────────────────────────────────────────
    //  Template deployment
    // ──────────────────────────────────────────────

    /**
     * @notice Deploy all rules from a template into a target PolicyRegistry.
     * @dev The caller must be the owner of the target PolicyRegistry so
     *      that `addRule()` succeeds.  Each rule is added individually,
     *      preserving fine-grained control.  A deployment record is stored
     *      for audit purposes.
     *
     *      **Gas consideration**: Large templates with many rules may
     *      approach block gas limits.  Consider splitting deployment across
     *      multiple transactions using `deployTemplateRange()` if needed.
     *
     * @param _templateId The template to deploy.
     * @param _registry   The target PolicyRegistry contract.
     * @return ruleIds    Array of rule IDs assigned by the PolicyRegistry.
     */
    function deployTemplate(
        uint256 _templateId,
        PolicyRegistry _registry
    ) external onlyOwner returns (uint256[] memory ruleIds) {
        require(_templateId < nextTemplateId, "Template does not exist");
        require(templates[_templateId].active, "Template is not active");

        TemplateRule[] storage rules = templateRules[_templateId];
        uint256 count = rules.length;
        ruleIds = new uint256[](count);

        for (uint256 i = 0; i < count; i++) {
            ruleIds[i] = _registry.addRule(rules[i].pattern, rules[i].severity);
        }

        // Record the deployment
        deploymentHistory[_templateId].push(DeploymentRecord({
            templateId: _templateId,
            registryAddress: address(_registry),
            deployedAt: block.timestamp,
            rulesDeployed: count,
            ruleIds: ruleIds
        }));

        templates[_templateId].deploymentCount++;
        totalDeployments++;

        emit TemplateDeployed(_templateId, address(_registry), count);
    }

    /**
     * @notice Deploy a range of rules from a template (for gas-limited scenarios).
     * @dev Allows partial deployment when the full template exceeds gas limits.
     *      The caller tracks which ranges have been deployed.
     * @param _templateId The template to deploy from.
     * @param _registry   The target PolicyRegistry contract.
     * @param _startIdx   First rule index to deploy (inclusive).
     * @param _endIdx     Last rule index to deploy (exclusive).
     * @return ruleIds    Array of rule IDs assigned by the PolicyRegistry.
     */
    function deployTemplateRange(
        uint256 _templateId,
        PolicyRegistry _registry,
        uint256 _startIdx,
        uint256 _endIdx
    ) external onlyOwner returns (uint256[] memory ruleIds) {
        require(_templateId < nextTemplateId, "Template does not exist");
        require(templates[_templateId].active, "Template is not active");

        TemplateRule[] storage rules = templateRules[_templateId];
        require(_startIdx < _endIdx, "Invalid range");
        require(_endIdx <= rules.length, "End index out of bounds");

        uint256 count = _endIdx - _startIdx;
        ruleIds = new uint256[](count);

        for (uint256 i = 0; i < count; i++) {
            ruleIds[i] = _registry.addRule(
                rules[_startIdx + i].pattern,
                rules[_startIdx + i].severity
            );
        }

        // Record the partial deployment
        deploymentHistory[_templateId].push(DeploymentRecord({
            templateId: _templateId,
            registryAddress: address(_registry),
            deployedAt: block.timestamp,
            rulesDeployed: count,
            ruleIds: ruleIds
        }));

        templates[_templateId].deploymentCount++;
        totalDeployments++;

        emit TemplateDeployed(_templateId, address(_registry), count);
    }

    // ──────────────────────────────────────────────
    //  Read helpers
    // ──────────────────────────────────────────────

    /**
     * @notice Get the full metadata for a template.
     * @param _templateId The template to query.
     * @return The Template struct.
     */
    function getTemplate(uint256 _templateId) external view returns (Template memory) {
        require(_templateId < nextTemplateId, "Template does not exist");
        return templates[_templateId];
    }

    /**
     * @notice Get all rules in a template.
     * @param _templateId The template to query.
     * @return An array of TemplateRule structs.
     */
    function getTemplateRules(uint256 _templateId) external view returns (TemplateRule[] memory) {
        require(_templateId < nextTemplateId, "Template does not exist");
        return templateRules[_templateId];
    }

    /**
     * @notice Get a specific rule from a template by index.
     * @param _templateId The template to query.
     * @param _ruleIndex  The index of the rule within the template.
     * @return The TemplateRule struct.
     */
    function getTemplateRule(
        uint256 _templateId,
        uint256 _ruleIndex
    ) external view returns (TemplateRule memory) {
        require(_templateId < nextTemplateId, "Template does not exist");
        require(_ruleIndex < templateRules[_templateId].length, "Rule index out of bounds");
        return templateRules[_templateId][_ruleIndex];
    }

    /**
     * @notice Get all template IDs for a given protocol category.
     * @param _category The protocol category to filter by.
     * @return An array of template IDs.
     */
    function getTemplatesByCategory(
        ProtocolCategory _category
    ) external view returns (uint256[] memory) {
        return templatesByCategory[_category];
    }

    /**
     * @notice Get the deployment history for a template.
     * @param _templateId The template to query.
     * @return An array of DeploymentRecord structs.
     */
    function getDeploymentHistory(
        uint256 _templateId
    ) external view returns (DeploymentRecord[] memory) {
        require(_templateId < nextTemplateId, "Template does not exist");
        return deploymentHistory[_templateId];
    }

    /**
     * @notice Get the total number of templates ever created.
     * @return The next template ID (equal to the count of created templates).
     */
    function getTemplateCount() external view returns (uint256) {
        return nextTemplateId;
    }

    /**
     * @notice Get the number of templates in a specific category.
     * @param _category The protocol category to count.
     * @return The number of templates in that category.
     */
    function getCategoryCount(ProtocolCategory _category) external view returns (uint256) {
        return templatesByCategory[_category].length;
    }
}
