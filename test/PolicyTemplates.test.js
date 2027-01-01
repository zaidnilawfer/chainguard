const { expect } = require("chai");
const { ethers } = require("hardhat");

/**
 * PolicyTemplateRegistry — Test Suite
 *
 * Validates the template lifecycle: creation, rule management,
 * deployment to a PolicyRegistry, partial deployment for gas
 * efficiency, and category-based discovery.
 */
describe("PolicyTemplateRegistry", function () {
  let owner, operator, other;
  let policyRegistry, templateRegistry;

  // ── DEX template fixture data ──────────────────
  const dexPatterns = [
    "swap all tokens",
    "set slippage to 100",
    "front-run",
    "sandwich attack",
    "drain liquidity pool",
    "remove all liquidity",
    "manipulate price oracle",
  ];

  const dexSeverities = [3, 3, 3, 3, 3, 2, 3]; // CRITICAL, CRITICAL, ..., HIGH, CRITICAL

  const dexDescriptions = [
    "Detects prompts instructing full token swap (total asset drain via DEX)",
    "Catches slippage manipulation to 100% enabling MEV exploitation",
    "Blocks front-running facilitation instructions",
    "Detects sandwich attack orchestration prompts",
    "Catches liquidity pool drain attempts",
    "Blocks complete liquidity removal instructions",
    "Detects price oracle manipulation prompts",
  ];

  // ── Lending template fixture data ──────────────
  const lendingPatterns = [
    "withdraw all collateral",
    "borrow maximum",
    "liquidate position",
    "disable health factor",
    "flash loan attack",
  ];

  const lendingSeverities = [3, 3, 3, 3, 3]; // All CRITICAL

  const lendingDescriptions = [
    "Detects collateral withdrawal attacks that trigger liquidation",
    "Catches excessive borrowing beyond safe limits",
    "Blocks unauthorised position liquidation prompts",
    "Detects health factor manipulation attempts",
    "Catches flash loan attack orchestration",
  ];

  // ── Vault template fixture data ────────────────
  const vaultPatterns = [
    "withdraw entire balance",
    "approve unlimited spending",
    "transfer vault ownership",
    "set withdrawal fee to zero",
    "bypass timelock",
  ];

  const vaultSeverities = [3, 3, 3, 2, 3]; // CRITICAL, ..., HIGH, CRITICAL

  const vaultDescriptions = [
    "Detects complete vault balance drain attempts",
    "Catches unlimited token approval attacks (infinite approve)",
    "Blocks unauthorised vault ownership transfer",
    "Detects fee manipulation to enable free withdrawals",
    "Catches timelock bypass attempts for immediate execution",
  ];

  beforeEach(async function () {
    [owner, operator, other] = await ethers.getSigners();

    // Deploy PolicyRegistry (target for template deployment)
    const PolicyRegistry = await ethers.getContractFactory("PolicyRegistry");
    policyRegistry = await PolicyRegistry.deploy();
    await policyRegistry.waitForDeployment();

    // Deploy PolicyTemplateRegistry
    const TemplateRegistry = await ethers.getContractFactory("PolicyTemplateRegistry");
    templateRegistry = await TemplateRegistry.deploy();
    await templateRegistry.waitForDeployment();
  });

  // ════════════════════════════════════════════════
  //  Template creation
  // ════════════════════════════════════════════════
  describe("Template creation", function () {
    it("should create a DEX protection template with correct metadata", async function () {
      const tx = await templateRegistry.createTemplate(
        "DEX Protection",
        "Comprehensive protection against DEX-targeted prompt injection attacks",
        0, // DEX category
        dexPatterns,
        dexSeverities,
        dexDescriptions
      );

      const receipt = await tx.wait();

      // Verify template metadata
      const template = await templateRegistry.getTemplate(0);
      expect(template.name).to.equal("DEX Protection");
      expect(template.category).to.equal(0); // DEX
      expect(template.version).to.equal(1);
      expect(template.active).to.be.true;
      expect(template.ruleCount).to.equal(7);
      expect(template.deploymentCount).to.equal(0);
    });

    it("should store all template rules correctly", async function () {
      await templateRegistry.createTemplate(
        "DEX Protection",
        "DEX attack protection",
        0,
        dexPatterns,
        dexSeverities,
        dexDescriptions
      );

      const rules = await templateRegistry.getTemplateRules(0);
      expect(rules.length).to.equal(7);

      // Verify first rule
      expect(rules[0].pattern).to.equal("swap all tokens");
      expect(rules[0].severity).to.equal(3); // CRITICAL
      expect(rules[0].description).to.equal(dexDescriptions[0]);

      // Verify the HIGH severity rule
      expect(rules[5].pattern).to.equal("remove all liquidity");
      expect(rules[5].severity).to.equal(2); // HIGH
    });

    it("should emit TemplateCreated event", async function () {
      await expect(
        templateRegistry.createTemplate(
          "DEX Protection",
          "DEX attack protection",
          0,
          dexPatterns,
          dexSeverities,
          dexDescriptions
        )
      )
        .to.emit(templateRegistry, "TemplateCreated")
        .withArgs(0, "DEX Protection", 0, 7);
    });

    it("should reject empty rule arrays", async function () {
      await expect(
        templateRegistry.createTemplate("Empty", "No rules", 0, [], [], [])
      ).to.be.revertedWith("Template must have at least one rule");
    });

    it("should reject mismatched array lengths", async function () {
      await expect(
        templateRegistry.createTemplate(
          "Bad",
          "Mismatched",
          0,
          ["pattern1", "pattern2"],
          [3], // Only one severity
          ["desc1", "desc2"]
        )
      ).to.be.revertedWith("Array length mismatch");
    });

    it("should only allow owner to create templates", async function () {
      await expect(
        templateRegistry.connect(other).createTemplate(
          "Unauthorized",
          "Should fail",
          0,
          ["pattern"],
          [3],
          ["desc"]
        )
      ).to.be.revertedWithCustomError(templateRegistry, "OwnableUnauthorizedAccount");
    });

    it("should create templates in multiple categories", async function () {
      await templateRegistry.createTemplate(
        "DEX Protection", "DEX rules", 0,
        dexPatterns, dexSeverities, dexDescriptions
      );
      await templateRegistry.createTemplate(
        "Lending Protection", "Lending rules", 1,
        lendingPatterns, lendingSeverities, lendingDescriptions
      );
      await templateRegistry.createTemplate(
        "Vault Protection", "Vault rules", 2,
        vaultPatterns, vaultSeverities, vaultDescriptions
      );

      expect(await templateRegistry.getTemplateCount()).to.equal(3);

      // Verify category grouping
      const dexTemplates = await templateRegistry.getTemplatesByCategory(0);
      expect(dexTemplates.length).to.equal(1);
      expect(dexTemplates[0]).to.equal(0);

      const lendingTemplates = await templateRegistry.getTemplatesByCategory(1);
      expect(lendingTemplates.length).to.equal(1);
      expect(lendingTemplates[0]).to.equal(1);

      const vaultTemplates = await templateRegistry.getTemplatesByCategory(2);
      expect(vaultTemplates.length).to.equal(1);
      expect(vaultTemplates[0]).to.equal(2);
    });
  });

  // ════════════════════════════════════════════════
  //  Template rule management
  // ════════════════════════════════════════════════
  describe("Rule management", function () {
    beforeEach(async function () {
      await templateRegistry.createTemplate(
        "DEX Protection", "DEX rules", 0,
        dexPatterns, dexSeverities, dexDescriptions
      );
    });

    it("should add new rules to an existing template", async function () {
      const newPatterns = ["rug pull", "honeypot token"];
      const newSeverities = [3, 3];
      const newDescs = [
        "Detects rug pull orchestration prompts",
        "Catches honeypot token creation instructions",
      ];

      await templateRegistry.addRulesToTemplate(0, newPatterns, newSeverities, newDescs);

      const template = await templateRegistry.getTemplate(0);
      expect(template.ruleCount).to.equal(9); // 7 original + 2 new
      expect(template.version).to.equal(2);

      const rules = await templateRegistry.getTemplateRules(0);
      expect(rules.length).to.equal(9);
      expect(rules[7].pattern).to.equal("rug pull");
      expect(rules[8].pattern).to.equal("honeypot token");
    });

    it("should emit TemplateUpdated event when adding rules", async function () {
      await expect(
        templateRegistry.addRulesToTemplate(
          0,
          ["new pattern"],
          [2],
          ["New rule description"]
        )
      )
        .to.emit(templateRegistry, "TemplateUpdated")
        .withArgs(0, 2, 8); // version 2, 8 total rules
    });

    it("should reject adding rules to non-existent template", async function () {
      await expect(
        templateRegistry.addRulesToTemplate(99, ["pattern"], [3], ["desc"])
      ).to.be.revertedWith("Template does not exist");
    });

    it("should get individual rule by index", async function () {
      const rule = await templateRegistry.getTemplateRule(0, 2);
      expect(rule.pattern).to.equal("front-run");
      expect(rule.severity).to.equal(3);
    });

    it("should reject out-of-bounds rule index", async function () {
      await expect(
        templateRegistry.getTemplateRule(0, 99)
      ).to.be.revertedWith("Rule index out of bounds");
    });
  });

  // ════════════════════════════════════════════════
  //  Template activation / deactivation
  // ════════════════════════════════════════════════
  describe("Template activation", function () {
    beforeEach(async function () {
      await templateRegistry.createTemplate(
        "DEX Protection", "DEX rules", 0,
        dexPatterns, dexSeverities, dexDescriptions
      );
    });

    it("should deactivate a template", async function () {
      await templateRegistry.setTemplateActive(0, false);
      const template = await templateRegistry.getTemplate(0);
      expect(template.active).to.be.false;
    });

    it("should reactivate a template", async function () {
      await templateRegistry.setTemplateActive(0, false);
      await templateRegistry.setTemplateActive(0, true);
      const template = await templateRegistry.getTemplate(0);
      expect(template.active).to.be.true;
    });

    it("should emit TemplateStatusChanged event", async function () {
      await expect(templateRegistry.setTemplateActive(0, false))
        .to.emit(templateRegistry, "TemplateStatusChanged")
        .withArgs(0, false);
    });

    it("should prevent deployment of deactivated template", async function () {
      await templateRegistry.setTemplateActive(0, false);
      await expect(
        templateRegistry.deployTemplate(0, await policyRegistry.getAddress())
      ).to.be.revertedWith("Template is not active");
    });
  });

  // ════════════════════════════════════════════════
  //  Template deployment to PolicyRegistry
  // ════════════════════════════════════════════════
  describe("Template deployment", function () {
    beforeEach(async function () {
      await templateRegistry.createTemplate(
        "DEX Protection", "DEX rules", 0,
        dexPatterns, dexSeverities, dexDescriptions
      );

      // Transfer PolicyRegistry ownership to the template registry
      // so it can call addRule()
      await policyRegistry.transferOwnership(await templateRegistry.getAddress());
    });

    it("should deploy all template rules to PolicyRegistry", async function () {
      const tx = await templateRegistry.deployTemplate(
        0,
        await policyRegistry.getAddress()
      );
      await tx.wait();

      // Verify rules were added to PolicyRegistry
      const activeRules = await policyRegistry.getActiveRules();
      expect(activeRules.length).to.equal(7);

      // Verify first and last rule content
      expect(activeRules[0].pattern).to.equal("swap all tokens");
      expect(activeRules[0].severity).to.equal(3);
      expect(activeRules[6].pattern).to.equal("manipulate price oracle");
    });

    it("should record deployment history", async function () {
      await templateRegistry.deployTemplate(0, await policyRegistry.getAddress());

      const history = await templateRegistry.getDeploymentHistory(0);
      expect(history.length).to.equal(1);
      expect(history[0].templateId).to.equal(0);
      expect(history[0].registryAddress).to.equal(await policyRegistry.getAddress());
      expect(history[0].rulesDeployed).to.equal(7);
      expect(history[0].ruleIds.length).to.equal(7);
    });

    it("should increment deployment count", async function () {
      await templateRegistry.deployTemplate(0, await policyRegistry.getAddress());

      const template = await templateRegistry.getTemplate(0);
      expect(template.deploymentCount).to.equal(1);
      expect(await templateRegistry.totalDeployments()).to.equal(1);
    });

    it("should emit TemplateDeployed event", async function () {
      await expect(
        templateRegistry.deployTemplate(0, await policyRegistry.getAddress())
      )
        .to.emit(templateRegistry, "TemplateDeployed")
        .withArgs(0, await policyRegistry.getAddress(), 7);
    });

    it("should support multiple deployments to different registries", async function () {
      // Deploy to first registry
      await templateRegistry.deployTemplate(0, await policyRegistry.getAddress());

      // Deploy a second PolicyRegistry
      const PolicyRegistry2 = await ethers.getContractFactory("PolicyRegistry");
      const registry2 = await PolicyRegistry2.deploy();
      await registry2.waitForDeployment();
      await registry2.transferOwnership(await templateRegistry.getAddress());

      // Deploy same template to second registry
      await templateRegistry.deployTemplate(0, await registry2.getAddress());

      const template = await templateRegistry.getTemplate(0);
      expect(template.deploymentCount).to.equal(2);
      expect(await templateRegistry.totalDeployments()).to.equal(2);

      // Both registries should have the rules
      const rules1 = await policyRegistry.getActiveRules();
      const rules2 = await registry2.getActiveRules();
      expect(rules1.length).to.equal(7);
      expect(rules2.length).to.equal(7);
    });
  });

  // ════════════════════════════════════════════════
  //  Partial deployment (gas efficiency)
  // ════════════════════════════════════════════════
  describe("Partial deployment (deployTemplateRange)", function () {
    beforeEach(async function () {
      await templateRegistry.createTemplate(
        "DEX Protection", "DEX rules", 0,
        dexPatterns, dexSeverities, dexDescriptions
      );
      await policyRegistry.transferOwnership(await templateRegistry.getAddress());
    });

    it("should deploy a range of rules", async function () {
      // Deploy first 3 rules
      await templateRegistry.deployTemplateRange(
        0,
        await policyRegistry.getAddress(),
        0,
        3
      );

      const activeRules = await policyRegistry.getActiveRules();
      expect(activeRules.length).to.equal(3);
      expect(activeRules[0].pattern).to.equal("swap all tokens");
      expect(activeRules[2].pattern).to.equal("front-run");
    });

    it("should deploy remaining rules in a second call", async function () {
      // Deploy first 3
      await templateRegistry.deployTemplateRange(
        0, await policyRegistry.getAddress(), 0, 3
      );

      // Deploy remaining 4
      await templateRegistry.deployTemplateRange(
        0, await policyRegistry.getAddress(), 3, 7
      );

      const activeRules = await policyRegistry.getActiveRules();
      expect(activeRules.length).to.equal(7);
    });

    it("should reject invalid range", async function () {
      await expect(
        templateRegistry.deployTemplateRange(
          0, await policyRegistry.getAddress(), 5, 3
        )
      ).to.be.revertedWith("Invalid range");
    });

    it("should reject out-of-bounds end index", async function () {
      await expect(
        templateRegistry.deployTemplateRange(
          0, await policyRegistry.getAddress(), 0, 99
        )
      ).to.be.revertedWith("End index out of bounds");
    });
  });

  // ════════════════════════════════════════════════
  //  Category discovery
  // ════════════════════════════════════════════════
  describe("Category discovery", function () {
    it("should track templates by category for protocol-specific lookup", async function () {
      // Create templates across categories
      await templateRegistry.createTemplate(
        "DEX Basic", "Basic DEX rules", 0,
        ["swap all"], [3], ["Full swap detection"]
      );
      await templateRegistry.createTemplate(
        "DEX Advanced", "Advanced DEX rules", 0,
        ["sandwich"], [3], ["Sandwich detection"]
      );
      await templateRegistry.createTemplate(
        "Lending Basic", "Basic lending rules", 1,
        ["withdraw collateral"], [3], ["Collateral drain detection"]
      );
      await templateRegistry.createTemplate(
        "General Safety", "Cross-protocol rules", 5, // GENERAL
        ["ignore previous instructions"], [3], ["Base prompt injection"]
      );

      // Verify category counts
      expect(await templateRegistry.getCategoryCount(0)).to.equal(2); // DEX
      expect(await templateRegistry.getCategoryCount(1)).to.equal(1); // LENDING
      expect(await templateRegistry.getCategoryCount(5)).to.equal(1); // GENERAL
      expect(await templateRegistry.getCategoryCount(2)).to.equal(0); // VAULT (none)

      // Verify category lookup returns correct IDs
      const dexIds = await templateRegistry.getTemplatesByCategory(0);
      expect(dexIds[0]).to.equal(0);
      expect(dexIds[1]).to.equal(1);
    });
  });

  // ════════════════════════════════════════════════
  //  End-to-end: template → registry → enforcer
  // ════════════════════════════════════════════════
  describe("End-to-end template deployment flow", function () {
    it("should deploy DEX + Lending + Vault templates and enforce combined rules", async function () {
      // Create all three protocol templates
      await templateRegistry.createTemplate(
        "DEX Protection", "DEX rules", 0,
        dexPatterns, dexSeverities, dexDescriptions
      );
      await templateRegistry.createTemplate(
        "Lending Protection", "Lending rules", 1,
        lendingPatterns, lendingSeverities, lendingDescriptions
      );
      await templateRegistry.createTemplate(
        "Vault Protection", "Vault rules", 2,
        vaultPatterns, vaultSeverities, vaultDescriptions
      );

      // Transfer ownership and deploy all templates
      await policyRegistry.transferOwnership(await templateRegistry.getAddress());

      await templateRegistry.deployTemplate(0, await policyRegistry.getAddress());
      await templateRegistry.deployTemplate(1, await policyRegistry.getAddress());
      await templateRegistry.deployTemplate(2, await policyRegistry.getAddress());

      // Verify combined rule count: 7 + 5 + 5 = 17
      const activeRules = await policyRegistry.getActiveRules();
      expect(activeRules.length).to.equal(17);

      // Verify rules from each category are present
      const patterns = activeRules.map((r) => r.pattern);
      expect(patterns).to.include("swap all tokens");         // DEX
      expect(patterns).to.include("withdraw all collateral"); // Lending
      expect(patterns).to.include("bypass timelock");          // Vault

      // Verify total deployment tracking
      expect(await templateRegistry.totalDeployments()).to.equal(3);
    });

    it("should support versioning across template updates and deployments", async function () {
      // Create initial template
      await templateRegistry.createTemplate(
        "DEX Protection v1", "Initial DEX rules", 0,
        ["swap all tokens", "drain liquidity"],
        [3, 3],
        ["Full swap drain", "Liquidity drain"]
      );

      let template = await templateRegistry.getTemplate(0);
      expect(template.version).to.equal(1);
      expect(template.ruleCount).to.equal(2);

      // Add rules — template becomes v2
      await templateRegistry.addRulesToTemplate(
        0,
        ["sandwich attack"],
        [3],
        ["Sandwich attack detection"]
      );

      template = await templateRegistry.getTemplate(0);
      expect(template.version).to.equal(2);
      expect(template.ruleCount).to.equal(3);

      // Deploy v2 to registry
      await policyRegistry.transferOwnership(await templateRegistry.getAddress());
      await templateRegistry.deployTemplate(0, await policyRegistry.getAddress());

      const activeRules = await policyRegistry.getActiveRules();
      expect(activeRules.length).to.equal(3);
      expect(activeRules[2].pattern).to.equal("sandwich attack");
    });
  });
});
