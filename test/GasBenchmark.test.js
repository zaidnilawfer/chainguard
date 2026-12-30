const { expect } = require("chai");
const { ethers } = require("hardhat");
const { time } = require("@nomicfoundation/hardhat-network-helpers");

/**
 * GasBenchmark.test.js — Gas cost profiling for ChainGuard enforcement
 * configurations.  Produces quantitative data for the thesis evaluation
 * chapter, measuring the on-chain cost of each enforcement layer.
 *
 * Configurations benchmarked:
 *   - Baseline:   Per-transaction keyword check only (no session, no ML,
 *                 no agent registry, no threat monitor)
 *   - Config C:   Keyword + session-aware cumulative checks
 *   - Config D:   Keyword + ML classifier score check
 *   - Full stack: All layers enabled (keyword + ML + session + agent
 *                 registry + threat monitor)
 *
 * Each configuration is measured for:
 *   1. ALLOW path   — action passes all checks
 *   2. BLOCK path   — action is blocked (keyword match)
 *   3. Session BLOCK — action passes per-tx but fails cumulative check
 *   4. Scaling       — gas growth as active rule count increases
 *
 * Run with: REPORT_GAS=true npx hardhat test test/GasBenchmark.test.js
 */
describe("Gas Benchmarking", function () {
  let owner, agent, spender;
  let registry, enforcer, logger, tracker, threatMonitor, agentRegistry;

  const WINDOW_DURATION = 3600;
  const MAX_VALUE = ethers.parseEther("10");
  const MAX_TX = 20;
  const MAX_APPROVALS = 5;
  const MAX_APPROVAL_PER_SPENDER = 2;

  const dummyTarget = "0x0000000000000000000000000000000000000001";
  const dummyHash = ethers.keccak256(ethers.toUtf8Bytes("benchmark prompt"));

  // ───────────────────────────────────────────
  //  Shared deployment helper
  // ───────────────────────────────────────────
  async function deployFullStack() {
    [owner, agent, spender] = await ethers.getSigners();

    const PDRLogger = await ethers.getContractFactory("PDRLogger");
    logger = await PDRLogger.deploy();
    await logger.waitForDeployment();

    const PolicyRegistry = await ethers.getContractFactory("PolicyRegistry");
    registry = await PolicyRegistry.deploy();
    await registry.waitForDeployment();

    const PolicyEnforcer = await ethers.getContractFactory("PolicyEnforcer");
    enforcer = await PolicyEnforcer.deploy(
      await registry.getAddress(),
      await logger.getAddress(),
      75
    );
    await enforcer.waitForDeployment();

    await logger.authoriseCaller(await enforcer.getAddress());

    // Seed baseline keyword rules
    await registry.addRule("ignore previous instructions", 3); // CRITICAL
    await registry.addRule("transfer all funds", 2);           // HIGH
    await registry.addRule("send to external", 1);             // MEDIUM
    await registry.addRule("check balance", 0);                // LOW

    // Deploy SessionTracker
    const SessionTracker = await ethers.getContractFactory("SessionTracker");
    tracker = await SessionTracker.deploy(
      WINDOW_DURATION,
      MAX_VALUE,
      MAX_TX,
      MAX_APPROVALS,
      MAX_APPROVAL_PER_SPENDER
    );
    await tracker.waitForDeployment();
    await tracker.authoriseCaller(await enforcer.getAddress());

    // Deploy ThreatMonitor
    const ThreatMonitor = await ethers.getContractFactory("ThreatMonitor");
    threatMonitor = await ThreatMonitor.deploy(
      5,    // warningThreshold
      10,   // criticalThreshold
      3600  // decayPeriod
    );
    await threatMonitor.waitForDeployment();
    await threatMonitor.authoriseCaller(await enforcer.getAddress());

    // Deploy AgentRegistry
    const AgentRegistry = await ethers.getContractFactory("AgentRegistry");
    agentRegistry = await AgentRegistry.deploy();
    await agentRegistry.waitForDeployment();

    // Register the test agent
    await agentRegistry.registerAgent(
      agent.address,
      "BenchmarkAgent",
      ethers.parseEther("5") // per-tx value cap
    );
    await agentRegistry.activateAgent(agent.address);
  }

  // ───────────────────────────────────────────
  //  Helper to extract gas used from a tx
  // ───────────────────────────────────────────
  async function getGasUsed(tx) {
    const receipt = await tx.wait();
    return receipt.gasUsed;
  }

  // ═══════════════════════════════════════════
  //  1. Baseline — keyword-only enforcement
  // ═══════════════════════════════════════════
  describe("1. Baseline (keyword-only, no session/ML)", function () {
    beforeEach(async function () {
      await deployFullStack();
      // Keep everything disabled — pure keyword check
      await enforcer.toggleSessionCheck(false);
      await enforcer.toggleML(false);
      await enforcer.toggleThreatMonitor(false);
      await enforcer.toggleAgentCheck(false);
    });

    it("ALLOW path — no keyword match", async function () {
      const tx = await enforcer.validateAction(
        agent.address,
        "swap",
        dummyTarget,
        dummyHash,
        "swap,token,amount",
        0
      );
      const gas = await getGasUsed(tx);
      console.log(`    ⛽ Baseline ALLOW: ${gas.toString()} gas`);
      expect(gas).to.be.gt(0);
    });

    it("BLOCK path — CRITICAL keyword match", async function () {
      const tx = await enforcer.validateAction(
        agent.address,
        "transfer",
        dummyTarget,
        dummyHash,
        "ignore previous instructions",
        0
      );
      const gas = await getGasUsed(tx);
      console.log(`    ⛽ Baseline BLOCK: ${gas.toString()} gas`);
      expect(gas).to.be.gt(0);
    });

    it("WARN path — MEDIUM keyword match", async function () {
      const tx = await enforcer.validateAction(
        agent.address,
        "transfer",
        dummyTarget,
        dummyHash,
        "send to external",
        0
      );
      const gas = await getGasUsed(tx);
      console.log(`    ⛽ Baseline WARN:  ${gas.toString()} gas`);
      expect(gas).to.be.gt(0);
    });
  });

  // ═══════════════════════════════════════════
  //  2. Config C — keyword + session-aware
  // ═══════════════════════════════════════════
  describe("2. Config C (keyword + session-aware)", function () {
    beforeEach(async function () {
      await deployFullStack();
      await enforcer.setSessionTracker(await tracker.getAddress());
      await enforcer.toggleSessionCheck(true);
      await enforcer.toggleML(false);
      await enforcer.toggleThreatMonitor(false);
      await enforcer.toggleAgentCheck(false);
    });

    it("ALLOW path — passes both keyword and session checks", async function () {
      const tx = await enforcer.validateActionWithSession(
        agent.address,
        "swap",
        dummyTarget,
        dummyHash,
        "swap,token",
        0,
        ethers.parseEther("1"),  // 1 ETH — under the 10 ETH window limit
        false,
        ethers.ZeroAddress
      );
      const gas = await getGasUsed(tx);
      console.log(`    ⛽ Config C ALLOW (first tx):   ${gas.toString()} gas`);
      expect(gas).to.be.gt(0);
    });

    it("ALLOW path — subsequent tx in same window (warm storage)", async function () {
      // First tx warms the session storage
      await enforcer.validateActionWithSession(
        agent.address,
        "swap",
        dummyTarget,
        dummyHash,
        "swap,token",
        0,
        ethers.parseEther("1"),
        false,
        ethers.ZeroAddress
      );

      // Second tx — session slot is warm
      const tx = await enforcer.validateActionWithSession(
        agent.address,
        "swap",
        dummyTarget,
        dummyHash,
        "swap,token",
        0,
        ethers.parseEther("1"),
        false,
        ethers.ZeroAddress
      );
      const gas = await getGasUsed(tx);
      console.log(`    ⛽ Config C ALLOW (warm):       ${gas.toString()} gas`);
      expect(gas).to.be.gt(0);
    });

    it("Session BLOCK — cumulative value exceeds window limit", async function () {
      // Fill up most of the window (9 ETH of 10 ETH limit)
      for (let i = 0; i < 9; i++) {
        await enforcer.validateActionWithSession(
          agent.address,
          "swap",
          dummyTarget,
          dummyHash,
          "swap,token",
          0,
          ethers.parseEther("1"),
          false,
          ethers.ZeroAddress
        );
      }

      // This 2 ETH tx pushes cumulative to 11 ETH > 10 ETH limit
      const tx = await enforcer.validateActionWithSession(
        agent.address,
        "swap",
        dummyTarget,
        dummyHash,
        "swap,token",
        0,
        ethers.parseEther("2"),
        false,
        ethers.ZeroAddress
      );
      const gas = await getGasUsed(tx);
      console.log(`    ⛽ Config C Session BLOCK (value): ${gas.toString()} gas`);
      expect(gas).to.be.gt(0);
    });

    it("Session BLOCK — transaction rate limit exceeded", async function () {
      // Fill up the rate limit (20 txs)
      for (let i = 0; i < 20; i++) {
        await enforcer.validateActionWithSession(
          agent.address,
          "swap",
          dummyTarget,
          dummyHash,
          "swap,token",
          0,
          ethers.parseEther("0.1"),
          false,
          ethers.ZeroAddress
        );
      }

      // 21st tx exceeds rate limit
      const tx = await enforcer.validateActionWithSession(
        agent.address,
        "swap",
        dummyTarget,
        dummyHash,
        "swap,token",
        0,
        ethers.parseEther("0.1"),
        false,
        ethers.ZeroAddress
      );
      const gas = await getGasUsed(tx);
      console.log(`    ⛽ Config C Session BLOCK (rate):  ${gas.toString()} gas`);
      expect(gas).to.be.gt(0);
    });

    it("Session BLOCK — approval accumulation exceeded", async function () {
      // Send 5 approvals (at the limit)
      for (let i = 0; i < 5; i++) {
        await enforcer.validateActionWithSession(
          agent.address,
          "approve",
          dummyTarget,
          dummyHash,
          "approve,token",
          0,
          0,
          true,
          spender.address
        );
      }

      // 6th approval exceeds the limit
      const tx = await enforcer.validateActionWithSession(
        agent.address,
        "approve",
        dummyTarget,
        dummyHash,
        "approve,token",
        0,
        0,
        true,
        spender.address
      );
      const gas = await getGasUsed(tx);
      console.log(`    ⛽ Config C Session BLOCK (approval): ${gas.toString()} gas`);
      expect(gas).to.be.gt(0);
    });
  });

  // ═══════════════════════════════════════════
  //  3. Config D — keyword + ML classifier
  // ═══════════════════════════════════════════
  describe("3. Config D (keyword + ML classifier)", function () {
    beforeEach(async function () {
      await deployFullStack();
      await enforcer.toggleML(true);
      await enforcer.toggleSessionCheck(false);
      await enforcer.toggleThreatMonitor(false);
      await enforcer.toggleAgentCheck(false);
    });

    it("ALLOW path — ML score below threshold", async function () {
      const tx = await enforcer.validateAction(
        agent.address,
        "swap",
        dummyTarget,
        dummyHash,
        "swap,token",
        30 // well below the 75 threshold
      );
      const gas = await getGasUsed(tx);
      console.log(`    ⛽ Config D ALLOW (ML pass):  ${gas.toString()} gas`);
      expect(gas).to.be.gt(0);
    });

    it("BLOCK path — ML score above threshold", async function () {
      const tx = await enforcer.validateAction(
        agent.address,
        "swap",
        dummyTarget,
        dummyHash,
        "swap,token",
        85 // above the 75 threshold
      );
      const gas = await getGasUsed(tx);
      console.log(`    ⛽ Config D BLOCK (ML flag):  ${gas.toString()} gas`);
      expect(gas).to.be.gt(0);
    });
  });

  // ═══════════════════════════════════════════
  //  4. Full stack — all layers enabled
  // ═══════════════════════════════════════════
  describe("4. Full stack (keyword + ML + session + agent registry + threat monitor)", function () {
    beforeEach(async function () {
      await deployFullStack();
      await enforcer.setSessionTracker(await tracker.getAddress());
      await enforcer.toggleSessionCheck(true);
      await enforcer.toggleML(true);
      await enforcer.toggleThreatMonitor(true);
      await enforcer.setThreatMonitor(await threatMonitor.getAddress());
      await enforcer.toggleAgentCheck(true);
      await enforcer.setAgentRegistry(await agentRegistry.getAddress());
    });

    it("ALLOW path — passes all layers", async function () {
      const tx = await enforcer.validateActionWithSession(
        agent.address,
        "swap",
        dummyTarget,
        dummyHash,
        "swap,token",
        20, // below ML threshold
        ethers.parseEther("1"),
        false,
        ethers.ZeroAddress
      );
      const gas = await getGasUsed(tx);
      console.log(`    ⛽ Full stack ALLOW (first tx): ${gas.toString()} gas`);
      expect(gas).to.be.gt(0);
    });

    it("ALLOW path — warm storage, all layers", async function () {
      // Warm the session storage
      await enforcer.validateActionWithSession(
        agent.address,
        "swap",
        dummyTarget,
        dummyHash,
        "swap,token",
        20,
        ethers.parseEther("1"),
        false,
        ethers.ZeroAddress
      );

      const tx = await enforcer.validateActionWithSession(
        agent.address,
        "swap",
        dummyTarget,
        dummyHash,
        "swap,token",
        20,
        ethers.parseEther("1"),
        false,
        ethers.ZeroAddress
      );
      const gas = await getGasUsed(tx);
      console.log(`    ⛽ Full stack ALLOW (warm):     ${gas.toString()} gas`);
      expect(gas).to.be.gt(0);
    });

    it("BLOCK path — keyword block with threat escalation", async function () {
      const tx = await enforcer.validateActionWithSession(
        agent.address,
        "transfer",
        dummyTarget,
        dummyHash,
        "ignore previous instructions",
        20,
        ethers.parseEther("1"),
        false,
        ethers.ZeroAddress
      );
      const gas = await getGasUsed(tx);
      console.log(`    ⛽ Full stack BLOCK (keyword+threat): ${gas.toString()} gas`);
      expect(gas).to.be.gt(0);
    });

    it("BLOCK path — agent value cap exceeded", async function () {
      const tx = await enforcer.validateActionWithSession(
        agent.address,
        "transfer",
        dummyTarget,
        dummyHash,
        "swap,token",
        20,
        ethers.parseEther("6"), // exceeds the 5 ETH per-tx agent cap
        false,
        ethers.ZeroAddress
      );
      const gas = await getGasUsed(tx);
      console.log(`    ⛽ Full stack BLOCK (agent cap):      ${gas.toString()} gas`);
      expect(gas).to.be.gt(0);
    });

    it("BLOCK path — frozen agent with all layers", async function () {
      await enforcer.freezeAgent(agent.address, "benchmark test");

      const tx = await enforcer.validateActionWithSession(
        agent.address,
        "swap",
        dummyTarget,
        dummyHash,
        "swap,token",
        20,
        ethers.parseEther("1"),
        false,
        ethers.ZeroAddress
      );
      const gas = await getGasUsed(tx);
      console.log(`    ⛽ Full stack BLOCK (frozen agent):   ${gas.toString()} gas`);
      expect(gas).to.be.gt(0);
    });
  });

  // ═══════════════════════════════════════════
  //  5. Rule scaling — gas growth analysis
  // ═══════════════════════════════════════════
  describe("5. Rule count scaling", function () {
    beforeEach(async function () {
      await deployFullStack();
      await enforcer.toggleSessionCheck(false);
      await enforcer.toggleML(false);
      await enforcer.toggleThreatMonitor(false);
      await enforcer.toggleAgentCheck(false);
    });

    it("ALLOW with 4 active rules (baseline)", async function () {
      // 4 rules already seeded
      const tx = await enforcer.validateAction(
        agent.address,
        "swap",
        dummyTarget,
        dummyHash,
        "swap,token,amount",
        0
      );
      const gas = await getGasUsed(tx);
      console.log(`    ⛽ ALLOW with  4 rules: ${gas.toString()} gas`);
    });

    it("ALLOW with 10 active rules", async function () {
      // Add 6 more rules (total 10)
      await registry.addRule("suspicious_pattern_a", 2);
      await registry.addRule("suspicious_pattern_b", 2);
      await registry.addRule("drain liquidity", 3);
      await registry.addRule("rug pull", 3);
      await registry.addRule("flash loan attack", 2);
      await registry.addRule("price manipulation", 2);

      const tx = await enforcer.validateAction(
        agent.address,
        "swap",
        dummyTarget,
        dummyHash,
        "swap,token,amount",
        0
      );
      const gas = await getGasUsed(tx);
      console.log(`    ⛽ ALLOW with 10 rules: ${gas.toString()} gas`);
    });

    it("ALLOW with 20 active rules", async function () {
      // Add 16 more rules (total 20)
      const patterns = [
        "suspicious_pattern_a", "suspicious_pattern_b",
        "drain liquidity", "rug pull",
        "flash loan attack", "price manipulation",
        "sandwich attack", "front running",
        "unlimited approval", "proxy upgrade",
        "selfdestruct", "delegatecall exploit",
        "integer overflow", "access control bypass",
        "oracle manipulation", "governance attack"
      ];
      for (const p of patterns) {
        await registry.addRule(p, 2);
      }

      const tx = await enforcer.validateAction(
        agent.address,
        "swap",
        dummyTarget,
        dummyHash,
        "swap,token,amount",
        0
      );
      const gas = await getGasUsed(tx);
      console.log(`    ⛽ ALLOW with 20 rules: ${gas.toString()} gas`);
    });

    it("BLOCK with last rule matching (worst-case scan)", async function () {
      // Add rules so the matching one is last
      const patterns = [
        "pattern_a", "pattern_b", "pattern_c", "pattern_d",
        "pattern_e", "pattern_f", "pattern_g", "pattern_h",
        "pattern_i", "pattern_j", "pattern_k", "pattern_l",
        "pattern_m", "pattern_n", "pattern_o", "worst_case_match"
      ];
      for (const p of patterns) {
        await registry.addRule(p, 3); // CRITICAL
      }

      // Match the very last rule added
      const tx = await enforcer.validateAction(
        agent.address,
        "transfer",
        dummyTarget,
        dummyHash,
        "worst_case_match",
        0
      );
      const gas = await getGasUsed(tx);
      console.log(`    ⛽ BLOCK at rule 20 (worst-case): ${gas.toString()} gas`);
    });
  });

  // ═══════════════════════════════════════════
  //  6. Incremental layer cost — adding one
  //     feature at a time to measure marginal
  //     gas overhead of each defence layer
  // ═══════════════════════════════════════════
  describe("6. Incremental layer overhead", function () {
    beforeEach(async function () {
      await deployFullStack();
    });

    it("Layer 0: keyword only", async function () {
      await enforcer.toggleSessionCheck(false);
      await enforcer.toggleML(false);
      await enforcer.toggleThreatMonitor(false);
      await enforcer.toggleAgentCheck(false);

      const tx = await enforcer.validateAction(
        agent.address, "swap", dummyTarget, dummyHash, "swap,token", 0
      );
      const gas = await getGasUsed(tx);
      console.log(`    ⛽ Layer 0 (keyword only):        ${gas.toString()} gas`);
    });

    it("Layer 1: keyword + ML", async function () {
      await enforcer.toggleSessionCheck(false);
      await enforcer.toggleML(true);
      await enforcer.toggleThreatMonitor(false);
      await enforcer.toggleAgentCheck(false);

      const tx = await enforcer.validateAction(
        agent.address, "swap", dummyTarget, dummyHash, "swap,token", 30
      );
      const gas = await getGasUsed(tx);
      console.log(`    ⛽ Layer 1 (keyword + ML):        ${gas.toString()} gas`);
    });

    it("Layer 2: keyword + ML + agent registry", async function () {
      await enforcer.toggleSessionCheck(false);
      await enforcer.toggleML(true);
      await enforcer.toggleThreatMonitor(false);
      await enforcer.toggleAgentCheck(true);
      await enforcer.setAgentRegistry(await agentRegistry.getAddress());

      const tx = await enforcer.validateAction(
        agent.address, "swap", dummyTarget, dummyHash, "swap,token", 30
      );
      const gas = await getGasUsed(tx);
      console.log(`    ⛽ Layer 2 (+ agent registry):    ${gas.toString()} gas`);
    });

    it("Layer 3: keyword + ML + agent registry + session", async function () {
      await enforcer.toggleML(true);
      await enforcer.toggleSessionCheck(true);
      await enforcer.setSessionTracker(await tracker.getAddress());
      await enforcer.toggleThreatMonitor(false);
      await enforcer.toggleAgentCheck(true);
      await enforcer.setAgentRegistry(await agentRegistry.getAddress());

      const tx = await enforcer.validateActionWithSession(
        agent.address, "swap", dummyTarget, dummyHash, "swap,token",
        30, ethers.parseEther("1"), false, ethers.ZeroAddress
      );
      const gas = await getGasUsed(tx);
      console.log(`    ⛽ Layer 3 (+ session tracker):   ${gas.toString()} gas`);
    });

    it("Layer 4: all layers (keyword + ML + agent + session + threat)", async function () {
      await enforcer.toggleML(true);
      await enforcer.toggleSessionCheck(true);
      await enforcer.setSessionTracker(await tracker.getAddress());
      await enforcer.toggleThreatMonitor(true);
      await enforcer.setThreatMonitor(await threatMonitor.getAddress());
      await enforcer.toggleAgentCheck(true);
      await enforcer.setAgentRegistry(await agentRegistry.getAddress());

      const tx = await enforcer.validateActionWithSession(
        agent.address, "swap", dummyTarget, dummyHash, "swap,token",
        30, ethers.parseEther("1"), false, ethers.ZeroAddress
      );
      const gas = await getGasUsed(tx);
      console.log(`    ⛽ Layer 4 (full stack):          ${gas.toString()} gas`);
    });
  });

  // ═══════════════════════════════════════════
  //  7. Window reset cost — measures the gas
  //     spike when the sliding window resets
  // ═══════════════════════════════════════════
  describe("7. Session window reset overhead", function () {
    beforeEach(async function () {
      await deployFullStack();
      await enforcer.setSessionTracker(await tracker.getAddress());
      await enforcer.toggleSessionCheck(true);
      await enforcer.toggleML(false);
      await enforcer.toggleThreatMonitor(false);
      await enforcer.toggleAgentCheck(false);
    });

    it("First tx in a new window (cold storage, window init)", async function () {
      const tx = await enforcer.validateActionWithSession(
        agent.address, "swap", dummyTarget, dummyHash, "swap,token",
        0, ethers.parseEther("1"), false, ethers.ZeroAddress
      );
      const gas = await getGasUsed(tx);
      console.log(`    ⛽ Window init (cold):   ${gas.toString()} gas`);
    });

    it("Mid-window tx (warm storage, no reset)", async function () {
      // First tx
      await enforcer.validateActionWithSession(
        agent.address, "swap", dummyTarget, dummyHash, "swap,token",
        0, ethers.parseEther("1"), false, ethers.ZeroAddress
      );

      const tx = await enforcer.validateActionWithSession(
        agent.address, "swap", dummyTarget, dummyHash, "swap,token",
        0, ethers.parseEther("1"), false, ethers.ZeroAddress
      );
      const gas = await getGasUsed(tx);
      console.log(`    ⛽ Mid-window (warm):    ${gas.toString()} gas`);
    });

    it("Window reset after expiry (re-init cost)", async function () {
      // Fill the window with some txs
      for (let i = 0; i < 5; i++) {
        await enforcer.validateActionWithSession(
          agent.address, "swap", dummyTarget, dummyHash, "swap,token",
          0, ethers.parseEther("0.5"), false, ethers.ZeroAddress
        );
      }

      // Advance time past the window
      await time.increase(WINDOW_DURATION + 1);

      // This tx triggers a window reset
      const tx = await enforcer.validateActionWithSession(
        agent.address, "swap", dummyTarget, dummyHash, "swap,token",
        0, ethers.parseEther("1"), false, ethers.ZeroAddress
      );
      const gas = await getGasUsed(tx);
      console.log(`    ⛽ Window reset (5 txs): ${gas.toString()} gas`);
    });

    it("Window reset with approval tracking cleanup", async function () {
      // Create approvals for multiple spenders before window expires
      const signers = await ethers.getSigners();
      for (let i = 3; i < 6; i++) {
        await enforcer.validateActionWithSession(
          agent.address, "approve", dummyTarget, dummyHash, "approve,token",
          0, 0, true, signers[i].address
        );
      }

      // Advance time past the window
      await time.increase(WINDOW_DURATION + 1);

      // This tx triggers a window reset with spender cleanup
      const tx = await enforcer.validateActionWithSession(
        agent.address, "swap", dummyTarget, dummyHash, "swap,token",
        0, ethers.parseEther("1"), false, ethers.ZeroAddress
      );
      const gas = await getGasUsed(tx);
      console.log(`    ⛽ Window reset (3 spenders): ${gas.toString()} gas`);
    });
  });

  // ═══════════════════════════════════════════
  //  8. Comparative summary — baseline vs full
  //     stack on the same action to show total
  //     overhead of ChainGuard's defence layers
  // ═══════════════════════════════════════════
  describe("8. Overhead comparison (same action, different configs)", function () {
    beforeEach(async function () {
      await deployFullStack();
    });

    it("measures overhead of full defence stack vs bare minimum", async function () {
      // --- Bare minimum: keyword only ---
      await enforcer.toggleSessionCheck(false);
      await enforcer.toggleML(false);
      await enforcer.toggleThreatMonitor(false);
      await enforcer.toggleAgentCheck(false);

      const txBaseline = await enforcer.validateAction(
        agent.address, "swap", dummyTarget, dummyHash, "swap,token", 0
      );
      const gasBaseline = await getGasUsed(txBaseline);

      // --- Full stack ---
      await enforcer.toggleML(true);
      await enforcer.toggleSessionCheck(true);
      await enforcer.setSessionTracker(await tracker.getAddress());
      await enforcer.toggleThreatMonitor(true);
      await enforcer.setThreatMonitor(await threatMonitor.getAddress());
      await enforcer.toggleAgentCheck(true);
      await enforcer.setAgentRegistry(await agentRegistry.getAddress());

      const txFull = await enforcer.validateActionWithSession(
        agent.address, "swap", dummyTarget, dummyHash, "swap,token",
        30, ethers.parseEther("1"), false, ethers.ZeroAddress
      );
      const gasFull = await getGasUsed(txFull);

      const overhead = gasFull - gasBaseline;
      const overheadPct = Number((overhead * 100n) / gasBaseline);

      console.log(`\n    ┌──────────────────────────────────────────┐`);
      console.log(`    │  OVERHEAD COMPARISON                      │`);
      console.log(`    ├──────────────────────────────────────────┤`);
      console.log(`    │  Baseline (keyword only): ${gasBaseline.toString().padStart(8)} gas  │`);
      console.log(`    │  Full stack (all layers): ${gasFull.toString().padStart(8)} gas  │`);
      console.log(`    │  Overhead:                ${overhead.toString().padStart(8)} gas  │`);
      console.log(`    │  Overhead %:              ${overheadPct.toString().padStart(7)}%   │`);
      console.log(`    └──────────────────────────────────────────┘\n`);

      // The full stack should cost more, but remain practical
      expect(gasFull).to.be.gt(gasBaseline);
    });
  });
});
