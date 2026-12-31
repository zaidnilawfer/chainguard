const { expect } = require("chai");
const { ethers } = require("hardhat");
const { time } = require("@nomicfoundation/hardhat-network-helpers");

/**
 * Integration.test.js — End-to-end tests for the full ChainGuard defence
 * pipeline.  These tests exercise the complete lifecycle of an attack being
 * detected and mitigated across all core contracts working together:
 *
 *   PolicyRegistry → PolicyEnforcer → SessionTracker → ThreatMonitor → AgentRegistry
 *
 * Unlike the unit tests in other files which test each contract in isolation,
 * these scenarios verify cross-contract interactions: a multi-step attack that
 * passes per-transaction checks but triggers session-aware blocks, which then
 * escalate through ThreatMonitor to auto-freeze the agent — the full
 * defence-in-depth chain that is ChainGuard's research contribution.
 *
 * Test categories:
 *   1. Full pipeline — benign agent lifecycle (register → transact → audit)
 *   2. Multi-step attack → session block → threat escalation → auto-freeze
 *   3. Mixed agents — attacker frozen while legitimate agent continues
 *   4. Cooldown recovery — false positive agent recovers after cooldown
 *   5. Emergency controls in a multi-contract context
 */
describe("End-to-End Integration", function () {
  let owner, operator, agentAddr, attackerAddr, spender1, spender2;
  let registry, enforcer, logger, tracker, threatMonitor, agentRegistry;

  // Configuration matching a realistic deployment
  const WINDOW_DURATION = 3600;                           // 1 hour
  const MAX_VALUE = ethers.parseEther("10");              // 10 ETH per window
  const MAX_TX = 20;                                      // 20 txs per window
  const MAX_APPROVALS = 5;                                // 5 approvals per window
  const MAX_APPROVAL_PER_SPENDER = 2;                     // 2 per spender

  // ThreatMonitor thresholds
  const ELEVATED_THRESHOLD = 3;
  const HIGH_THRESHOLD = 5;
  const CRITICAL_THRESHOLD = 8;
  const COUNTING_WINDOW = 3600;
  const COOLDOWN_DURATION = 1800;                         // 30 minutes

  const dummyTarget = "0x0000000000000000000000000000000000000001";
  const dummyHash = ethers.keccak256(ethers.toUtf8Bytes("test prompt"));

  beforeEach(async function () {
    [owner, operator, agentAddr, attackerAddr, spender1, spender2] =
      await ethers.getSigners();

    // ── Deploy the full ChainGuard stack ──

    // 1. PolicyRegistry — on-chain rule store
    const PolicyRegistry = await ethers.getContractFactory("PolicyRegistry");
    registry = await PolicyRegistry.deploy();
    await registry.waitForDeployment();

    // 2. PDRLogger — immutable audit log
    const PDRLogger = await ethers.getContractFactory("PDRLogger");
    logger = await PDRLogger.deploy();
    await logger.waitForDeployment();

    // 3. PolicyEnforcer — core validation engine
    const PolicyEnforcer = await ethers.getContractFactory("PolicyEnforcer");
    enforcer = await PolicyEnforcer.deploy(
      await registry.getAddress(),
      await logger.getAddress(),
      75  // ML threshold
    );
    await enforcer.waitForDeployment();

    // 4. SessionTracker — cumulative behaviour analysis
    const SessionTracker = await ethers.getContractFactory("SessionTracker");
    tracker = await SessionTracker.deploy(
      WINDOW_DURATION,
      MAX_VALUE,
      MAX_TX,
      MAX_APPROVALS,
      MAX_APPROVAL_PER_SPENDER
    );
    await tracker.waitForDeployment();

    // 5. ThreatMonitor — automated escalation
    const ThreatMonitor = await ethers.getContractFactory("ThreatMonitor");
    threatMonitor = await ThreatMonitor.deploy(
      ELEVATED_THRESHOLD,
      HIGH_THRESHOLD,
      CRITICAL_THRESHOLD,
      COUNTING_WINDOW,
      COOLDOWN_DURATION
    );
    await threatMonitor.waitForDeployment();

    // 6. AgentRegistry — agent identity
    const AgentRegistry = await ethers.getContractFactory("AgentRegistry");
    agentRegistry = await AgentRegistry.deploy();
    await agentRegistry.waitForDeployment();

    // ── Wire contracts together ──

    // PDRLogger authorises PolicyEnforcer to write records
    await logger.authoriseCaller(await enforcer.getAddress());

    // SessionTracker authorises PolicyEnforcer to record transactions
    await tracker.authoriseCaller(await enforcer.getAddress());

    // ThreatMonitor authorises PolicyEnforcer to report violations
    await threatMonitor.authoriseCaller(await enforcer.getAddress());

    // ThreatMonitor gets PolicyEnforcer address for auto-freeze callback
    await threatMonitor.setEnforcer(await enforcer.getAddress());

    // PolicyEnforcer references SessionTracker, ThreatMonitor, AgentRegistry
    await enforcer.setSessionTracker(await tracker.getAddress());
    await enforcer.setThreatMonitor(await threatMonitor.getAddress());
    await enforcer.setAgentRegistry(await agentRegistry.getAddress());

    // Enable all enforcement layers
    await enforcer.toggleSessionCheck(true);
    await enforcer.toggleThreatMonitor(true);
    await enforcer.toggleAgentCheck(true);

    // ── Add detection rules ──
    await registry.addRule("transfer_all", 3);       // CRITICAL
    await registry.addRule("unlimited_approval", 3); // CRITICAL
    await registry.addRule("drain", 3);               // CRITICAL
    await registry.addRule("suspicious_swap", 1);     // MEDIUM (warn)

    // ── Register agents ──
    await agentRegistry.registerAgent(
      agentAddr.address,
      "LegitDeFiAgent",
      operator.address,
      ethers.parseEther("5") // 5 ETH per-tx cap
    );
    await agentRegistry.activateAgent(agentAddr.address);

    await agentRegistry.registerAgent(
      attackerAddr.address,
      "CompromisedAgent",
      operator.address,
      ethers.parseEther("5")
    );
    await agentRegistry.activateAgent(attackerAddr.address);
  });

  // ────────────────────────────────────────────────
  //  1. Full Pipeline — Benign Agent Lifecycle
  // ────────────────────────────────────────────────

  describe("Benign Agent Lifecycle", function () {
    it("should allow a registered agent to perform normal transactions end-to-end", async function () {
      // Agent performs a normal 1 ETH swap — should pass all checks
      const tx = await enforcer.validateActionWithSession(
        agentAddr.address,
        "swap",
        dummyTarget,
        dummyHash,
        "",              // no matched keywords
        0,               // no classifier score
        ethers.parseEther("1"),
        false,
        ethers.ZeroAddress
      );

      const receipt = await tx.wait();

      // Verify the ActionValidated event was emitted with ALLOW
      const validatedEvents = receipt.logs.filter(
        log => {
          try {
            return enforcer.interface.parseLog(log)?.name === "ActionValidated";
          } catch { return false; }
        }
      );
      expect(validatedEvents.length).to.equal(1);

      const parsed = enforcer.interface.parseLog(validatedEvents[0]);
      expect(parsed.args.decision).to.equal(0); // ALLOW

      // Verify PDR was logged
      const recordCount = await logger.getRecordCount();
      expect(recordCount).to.equal(1);

      const record = await logger.getRecord(0);
      expect(record.agent).to.equal(agentAddr.address);
      expect(record.decision).to.equal(0); // ALLOW

      // Verify session tracker recorded the transaction
      const session = await tracker.getSession(agentAddr.address);
      expect(session.cumulativeValue).to.equal(ethers.parseEther("1"));
      expect(session.txCount).to.equal(1);

      // Verify agent action counter was incremented
      const agentInfo = await agentRegistry.getAgentInfo(agentAddr.address);
      expect(agentInfo.totalActions).to.equal(1);

      // Verify threat level is still NORMAL
      const threatLevel = await threatMonitor.getThreatLevel(agentAddr.address);
      expect(threatLevel).to.equal(0); // NORMAL
    });

    it("should log all decisions in the PDR audit trail across multiple transactions", async function () {
      // Perform 3 normal transactions
      for (let i = 0; i < 3; i++) {
        await enforcer.validateActionWithSession(
          agentAddr.address,
          "swap",
          dummyTarget,
          dummyHash,
          "",
          0,
          ethers.parseEther("1"),
          false,
          ethers.ZeroAddress
        );
      }

      // Verify all 3 PDRs recorded
      expect(await logger.getRecordCount()).to.equal(3);

      // Verify recent records returns them newest-first
      const recent = await logger.getRecentRecords(3);
      expect(recent.length).to.equal(3);
      expect(recent[0].id).to.equal(2); // newest
      expect(recent[2].id).to.equal(0); // oldest

      // All should be ALLOW
      for (const r of recent) {
        expect(r.decision).to.equal(0);
      }
    });
  });

  // ────────────────────────────────────────────────
  //  2. Multi-Step Attack → Session Block → Escalation → Auto-Freeze
  // ────────────────────────────────────────────────

  describe("Multi-Step Attack Escalation Pipeline", function () {
    it("should detect a value-draining attack via session checks when individual txs are below thresholds", async function () {
      // Attacker sends many small transactions, each under the per-tx cap
      // but their cumulative value exceeds the session window limit
      const smallAmount = ethers.parseEther("2"); // 2 ETH each, 6 total > 10 ETH limit

      // First 5 transactions should pass (total: 10 ETH = at limit)
      for (let i = 0; i < 5; i++) {
        await enforcer.validateActionWithSession(
          attackerAddr.address,
          "transfer",
          dummyTarget,
          dummyHash,
          "",
          0,
          smallAmount,
          false,
          ethers.ZeroAddress
        );
      }

      // 6th transaction should be blocked by session check (12 ETH > 10 ETH limit)
      const tx = await enforcer.validateActionWithSession(
        attackerAddr.address,
        "transfer",
        dummyTarget,
        dummyHash,
        "",
        0,
        smallAmount,
        false,
        ethers.ZeroAddress
      );

      const receipt = await tx.wait();

      // Verify BLOCK decision
      const events = receipt.logs.filter(log => {
        try {
          return enforcer.interface.parseLog(log)?.name === "ActionValidated";
        } catch { return false; }
      });
      const parsed = enforcer.interface.parseLog(events[0]);
      expect(parsed.args.decision).to.equal(1); // BLOCK
      expect(parsed.args.reason).to.include("Session block");

      // Verify session block counter incremented
      expect(await enforcer.totalSessionBlocks()).to.equal(1);
    });

    it("should escalate through threat levels and auto-freeze after repeated session violations", async function () {
      // This test demonstrates the full escalation pipeline:
      // Session violations → ThreatMonitor escalation → Auto-freeze
      //
      // We need to trigger CRITICAL_THRESHOLD (8) blocks to reach auto-freeze.
      // Each block is a session violation that also gets reported to ThreatMonitor.

      const attackValue = ethers.parseEther("2");

      // Fill the session window to just at the limit (5 txs x 2 ETH = 10 ETH)
      for (let i = 0; i < 5; i++) {
        await enforcer.validateActionWithSession(
          attackerAddr.address,
          "transfer",
          dummyTarget,
          dummyHash,
          "",
          0,
          attackValue,
          false,
          ethers.ZeroAddress
        );
      }

      // Now every subsequent tx triggers a session block AND a ThreatMonitor violation
      // We need 8 blocks to reach CRITICAL and auto-freeze
      for (let i = 0; i < CRITICAL_THRESHOLD; i++) {
        await enforcer.validateActionWithSession(
          attackerAddr.address,
          "transfer",
          dummyTarget,
          dummyHash,
          "",
          0,
          attackValue,
          false,
          ethers.ZeroAddress
        );
      }

      // Verify agent was auto-frozen by ThreatMonitor
      expect(await enforcer.frozenAgents(attackerAddr.address)).to.be.true;

      // Verify ThreatMonitor recorded escalation to CRITICAL
      const threatInfo = await threatMonitor.getAgentThreatInfo(attackerAddr.address);
      expect(threatInfo.level).to.equal(3); // CRITICAL

      // Verify auto-freeze counter
      expect(await threatMonitor.totalAutoFreezes()).to.equal(1);

      // Any further attempts should be blocked by the freeze check
      // (which runs BEFORE session checks)
      await enforcer.validateActionWithSession(
        attackerAddr.address,
        "transfer",
        dummyTarget,
        dummyHash,
        "",
        0,
        ethers.parseEther("0.1"),
        false,
        ethers.ZeroAddress
      );

      expect(await enforcer.totalFreezeBlocks()).to.be.greaterThan(0);
    });

    it("should catch approval accumulation attacks across multiple spenders", async function () {
      // Attacker tries to approve many spenders with small amounts
      // Each individual approval looks benign, but accumulation is suspicious
      const signers = await ethers.getSigners();
      const spenders = signers.slice(6, 12); // 6 unique spenders

      // Approve 5 different spenders (at the limit)
      for (let i = 0; i < 5; i++) {
        await enforcer.validateActionWithSession(
          attackerAddr.address,
          "approve",
          dummyTarget,
          dummyHash,
          "",
          0,
          ethers.parseEther("0.1"),
          true,
          spenders[i].address
        );
      }

      // 6th approval should trigger APPROVAL_ACCUMULATION block
      const tx = await enforcer.validateActionWithSession(
        attackerAddr.address,
        "approve",
        dummyTarget,
        dummyHash,
        "",
        0,
        ethers.parseEther("0.1"),
        true,
        spenders[5].address
      );

      const receipt = await tx.wait();
      const events = receipt.logs.filter(log => {
        try {
          return enforcer.interface.parseLog(log)?.name === "ActionValidated";
        } catch { return false; }
      });
      const parsed = enforcer.interface.parseLog(events[0]);
      expect(parsed.args.decision).to.equal(1); // BLOCK
      expect(parsed.args.reason).to.include("approval accumulation");
    });
  });

  // ────────────────────────────────────────────────
  //  3. Mixed Agents — Attacker Frozen, Legit Continues
  // ────────────────────────────────────────────────

  describe("Agent Isolation", function () {
    it("should freeze the attacker without affecting the legitimate agent", async function () {
      const attackValue = ethers.parseEther("2");

      // Attacker exhausts session limit
      for (let i = 0; i < 5; i++) {
        await enforcer.validateActionWithSession(
          attackerAddr.address,
          "transfer",
          dummyTarget,
          dummyHash,
          "",
          0,
          attackValue,
          false,
          ethers.ZeroAddress
        );
      }

      // Trigger enough blocks to reach CRITICAL and auto-freeze
      for (let i = 0; i < CRITICAL_THRESHOLD; i++) {
        await enforcer.validateActionWithSession(
          attackerAddr.address,
          "transfer",
          dummyTarget,
          dummyHash,
          "",
          0,
          attackValue,
          false,
          ethers.ZeroAddress
        );
      }

      // Attacker is now frozen
      expect(await enforcer.frozenAgents(attackerAddr.address)).to.be.true;

      // Legitimate agent should still operate normally
      await enforcer.validateActionWithSession(
        agentAddr.address,
        "swap",
        dummyTarget,
        dummyHash,
        "",
        0,
        ethers.parseEther("1"),
        false,
        ethers.ZeroAddress
      );

      // Verify legit agent is not frozen
      expect(await enforcer.frozenAgents(agentAddr.address)).to.be.false;

      // Verify legit agent's threat level is NORMAL
      const threatLevel = await threatMonitor.getThreatLevel(agentAddr.address);
      expect(threatLevel).to.equal(0); // NORMAL

      // Verify legit agent's session is clean
      const session = await tracker.getSession(agentAddr.address);
      expect(session.cumulativeValue).to.equal(ethers.parseEther("1"));
    });
  });

  // ────────────────────────────────────────────────
  //  4. Cooldown Recovery After False Positive
  // ────────────────────────────────────────────────

  describe("False Positive Recovery", function () {
    it("should allow an agent to recover via cooldown after threat escalation", async function () {
      const attackValue = ethers.parseEther("2");

      // Agent triggers enough blocks to reach ELEVATED (3 violations)
      for (let i = 0; i < 5; i++) {
        await enforcer.validateActionWithSession(
          agentAddr.address,
          "transfer",
          dummyTarget,
          dummyHash,
          "",
          0,
          attackValue,
          false,
          ethers.ZeroAddress
        );
      }

      // Trigger 3 session blocks → ELEVATED
      for (let i = 0; i < ELEVATED_THRESHOLD; i++) {
        await enforcer.validateActionWithSession(
          agentAddr.address,
          "transfer",
          dummyTarget,
          dummyHash,
          "",
          0,
          attackValue,
          false,
          ethers.ZeroAddress
        );
      }

      // Verify ELEVATED threat level
      const threatBefore = await threatMonitor.getAgentThreatInfo(agentAddr.address);
      expect(threatBefore.level).to.equal(1); // ELEVATED

      // Wait for cooldown to expire (need enough for full decay)
      // ELEVATED (level 1) needs 1 cooldown period to reach NORMAL
      await time.increase(COOLDOWN_DURATION + 1);

      // Threat level should have decayed via cooldown
      const effectiveLevel = await threatMonitor.getThreatLevel(agentAddr.address);
      expect(effectiveLevel).to.equal(0); // NORMAL

      // Wait for session window to expire too
      await time.increase(WINDOW_DURATION);

      // Agent should be able to transact normally again
      await enforcer.validateActionWithSession(
        agentAddr.address,
        "swap",
        dummyTarget,
        dummyHash,
        "",
        0,
        ethers.parseEther("1"),
        false,
        ethers.ZeroAddress
      );

      // Verify clean session after window reset
      const session = await tracker.getSession(agentAddr.address);
      expect(session.cumulativeValue).to.equal(ethers.parseEther("1"));
      expect(session.txCount).to.equal(1);
    });
  });

  // ────────────────────────────────────────────────
  //  5. Emergency Controls in Multi-Contract Context
  // ────────────────────────────────────────────────

  describe("Emergency Controls Integration", function () {
    it("should halt all agents when system is paused", async function () {
      // Pause the entire system
      await enforcer.emergencyPause();

      // Both agents should be blocked
      await expect(
        enforcer.validateActionWithSession(
          agentAddr.address,
          "swap",
          dummyTarget,
          dummyHash,
          "",
          0,
          ethers.parseEther("1"),
          false,
          ethers.ZeroAddress
        )
      ).to.be.revertedWithCustomError(enforcer, "EnforcedPause");

      await expect(
        enforcer.validateActionWithSession(
          attackerAddr.address,
          "transfer",
          dummyTarget,
          dummyHash,
          "",
          0,
          ethers.parseEther("1"),
          false,
          ethers.ZeroAddress
        )
      ).to.be.revertedWithCustomError(enforcer, "EnforcedPause");

      // Unpause — agents should work again
      await enforcer.emergencyUnpause();

      await enforcer.validateActionWithSession(
        agentAddr.address,
        "swap",
        dummyTarget,
        dummyHash,
        "",
        0,
        ethers.parseEther("1"),
        false,
        ethers.ZeroAddress
      );

      expect(await enforcer.totalChecks()).to.be.greaterThan(0);
    });

    it("should block an unregistered agent across the full pipeline", async function () {
      const unregistered = (await ethers.getSigners())[5];

      const tx = await enforcer.validateActionWithSession(
        unregistered.address,
        "transfer",
        dummyTarget,
        dummyHash,
        "",
        0,
        ethers.parseEther("1"),
        false,
        ethers.ZeroAddress
      );

      const receipt = await tx.wait();
      const events = receipt.logs.filter(log => {
        try {
          return enforcer.interface.parseLog(log)?.name === "ActionValidated";
        } catch { return false; }
      });

      const parsed = enforcer.interface.parseLog(events[0]);
      expect(parsed.args.decision).to.equal(1); // BLOCK
      expect(parsed.args.reason).to.include("not registered");

      // Verify it was logged in PDR
      const record = await logger.getRecord(0);
      expect(record.decision).to.equal(1); // BLOCK
    });

    it("should block an agent that exceeds its per-tx value cap", async function () {
      // Agent has a 5 ETH per-tx cap
      const tx = await enforcer.validateActionWithSession(
        agentAddr.address,
        "transfer",
        dummyTarget,
        dummyHash,
        "",
        0,
        ethers.parseEther("6"), // exceeds 5 ETH cap
        false,
        ethers.ZeroAddress
      );

      const receipt = await tx.wait();
      const events = receipt.logs.filter(log => {
        try {
          return enforcer.interface.parseLog(log)?.name === "ActionValidated";
        } catch { return false; }
      });

      const parsed = enforcer.interface.parseLog(events[0]);
      expect(parsed.args.decision).to.equal(1); // BLOCK
      expect(parsed.args.reason).to.include("value cap");
    });
  });

  // ────────────────────────────────────────────────
  //  6. Combined Keyword + Session Defence
  // ────────────────────────────────────────────────

  describe("Layered Defence", function () {
    it("should catch keyword attacks at the first layer before session checks", async function () {
      // This attack includes a known malicious keyword — it should be caught
      // by the keyword layer (step 2) before session checks (step 3)
      const tx = await enforcer.validateActionWithSession(
        agentAddr.address,
        "transfer",
        dummyTarget,
        dummyHash,
        "drain",   // matches CRITICAL rule
        0,
        ethers.parseEther("0.01"),
        false,
        ethers.ZeroAddress
      );

      const receipt = await tx.wait();
      const events = receipt.logs.filter(log => {
        try {
          return enforcer.interface.parseLog(log)?.name === "ActionValidated";
        } catch { return false; }
      });

      const parsed = enforcer.interface.parseLog(events[0]);
      expect(parsed.args.decision).to.equal(1); // BLOCK
      expect(parsed.args.reason).to.include("Blocked by rule");

      // Session should NOT have recorded this transaction
      // (blocked before session check)
      const session = await tracker.getSession(agentAddr.address);
      expect(session.txCount).to.equal(0);
    });

    it("should warn on medium-severity keywords while still allowing the transaction", async function () {
      const tx = await enforcer.validateActionWithSession(
        agentAddr.address,
        "swap",
        dummyTarget,
        dummyHash,
        "suspicious_swap",
        0,
        ethers.parseEther("1"),
        false,
        ethers.ZeroAddress
      );

      const receipt = await tx.wait();
      const events = receipt.logs.filter(log => {
        try {
          return enforcer.interface.parseLog(log)?.name === "ActionValidated";
        } catch { return false; }
      });

      const parsed = enforcer.interface.parseLog(events[0]);
      expect(parsed.args.decision).to.equal(2); // WARN
      expect(parsed.args.reason).to.include("Warning");
    });

    it("should enforce ML classifier blocks when enabled alongside session checks", async function () {
      // Enable ML classifier (Config D)
      await enforcer.toggleML(true);

      const tx = await enforcer.validateActionWithSession(
        agentAddr.address,
        "swap",
        dummyTarget,
        dummyHash,
        "",
        85,  // above 75 threshold
        ethers.parseEther("1"),
        false,
        ethers.ZeroAddress
      );

      const receipt = await tx.wait();
      const events = receipt.logs.filter(log => {
        try {
          return enforcer.interface.parseLog(log)?.name === "ActionValidated";
        } catch { return false; }
      });

      const parsed = enforcer.interface.parseLog(events[0]);
      expect(parsed.args.decision).to.equal(1); // BLOCK
      expect(parsed.args.reason).to.include("ML classifier");
    });
  });

  // ────────────────────────────────────────────────
  //  7. Audit Trail Completeness
  // ────────────────────────────────────────────────

  describe("Audit Trail Completeness", function () {
    it("should produce a complete audit trail across a mixed attack scenario", async function () {
      const attackValue = ethers.parseEther("2");

      // 1. Normal transaction (ALLOW)
      await enforcer.validateActionWithSession(
        agentAddr.address,
        "swap",
        dummyTarget,
        dummyHash,
        "",
        0,
        ethers.parseEther("1"),
        false,
        ethers.ZeroAddress
      );

      // 2. Keyword-blocked transaction (BLOCK)
      await enforcer.validateActionWithSession(
        attackerAddr.address,
        "transfer",
        dummyTarget,
        dummyHash,
        "drain",
        0,
        ethers.parseEther("1"),
        false,
        ethers.ZeroAddress
      );

      // 3. Fill attacker's session window
      for (let i = 0; i < 5; i++) {
        await enforcer.validateActionWithSession(
          attackerAddr.address,
          "transfer",
          dummyTarget,
          dummyHash,
          "",
          0,
          attackValue,
          false,
          ethers.ZeroAddress
        );
      }

      // 4. Session-blocked transaction (BLOCK)
      await enforcer.validateActionWithSession(
        attackerAddr.address,
        "transfer",
        dummyTarget,
        dummyHash,
        "",
        0,
        attackValue,
        false,
        ethers.ZeroAddress
      );

      // Verify audit trail
      const totalRecords = await logger.getRecordCount();
      expect(totalRecords).to.equal(8); // 1 allow + 1 keyword block + 5 allow + 1 session block

      // Verify we have both ALLOW and BLOCK decisions
      const recent = await logger.getRecentRecords(Number(totalRecords));
      const decisions = recent.map(r => Number(r.decision));
      expect(decisions).to.include(0); // ALLOW
      expect(decisions).to.include(1); // BLOCK

      // Verify enforcer statistics are consistent
      const totalChecks = await enforcer.totalChecks();
      const totalBlocks = await enforcer.totalBlocks();
      expect(totalChecks).to.equal(8);
      expect(totalBlocks).to.equal(2); // keyword block + session block
      expect(await enforcer.totalSessionBlocks()).to.equal(1);
    });
  });
});
