const { expect } = require("chai");
const { ethers } = require("hardhat");
const { time } = require("@nomicfoundation/hardhat-network-helpers");

describe("ThreatMonitor", function () {
  let owner, agent1, agent2, enforcer, unauthorised;
  let threatMonitor;
  let policyRegistry, pdrLogger, policyEnforcer, sessionTracker;

  // Default config: 3 → ELEVATED, 5 → HIGH, 8 → CRITICAL
  const ELEVATED_THRESHOLD = 3;
  const HIGH_THRESHOLD = 5;
  const CRITICAL_THRESHOLD = 8;
  const COUNTING_WINDOW = 3600; // 1 hour
  const COOLDOWN_DURATION = 1800; // 30 minutes

  beforeEach(async function () {
    [owner, agent1, agent2, enforcer, unauthorised] = await ethers.getSigners();

    // Deploy PolicyRegistry
    const PolicyRegistry = await ethers.getContractFactory("PolicyRegistry");
    policyRegistry = await PolicyRegistry.deploy();

    // Deploy PDRLogger
    const PDRLogger = await ethers.getContractFactory("PDRLogger");
    pdrLogger = await PDRLogger.deploy();

    // Deploy PolicyEnforcer
    const PolicyEnforcer = await ethers.getContractFactory("PolicyEnforcer");
    policyEnforcer = await PolicyEnforcer.deploy(
      await policyRegistry.getAddress(),
      await pdrLogger.getAddress(),
      75
    );

    // Authorise PolicyEnforcer on PDRLogger
    await pdrLogger.authoriseCaller(await policyEnforcer.getAddress());

    // Deploy ThreatMonitor
    const ThreatMonitor = await ethers.getContractFactory("ThreatMonitor");
    threatMonitor = await ThreatMonitor.deploy(
      ELEVATED_THRESHOLD,
      HIGH_THRESHOLD,
      CRITICAL_THRESHOLD,
      COUNTING_WINDOW,
      COOLDOWN_DURATION
    );

    // Authorise the enforcer signer as a caller for testing
    await threatMonitor.authoriseCaller(enforcer.address);
  });

  // ──────────────────────────────────────────
  //  Deployment & Configuration
  // ──────────────────────────────────────────

  describe("Deployment", function () {
    it("Should deploy with correct initial config", async function () {
      const cfg = await threatMonitor.config();
      expect(cfg.elevatedThreshold).to.equal(ELEVATED_THRESHOLD);
      expect(cfg.highThreshold).to.equal(HIGH_THRESHOLD);
      expect(cfg.criticalThreshold).to.equal(CRITICAL_THRESHOLD);
      expect(cfg.countingWindow).to.equal(COUNTING_WINDOW);
      expect(cfg.cooldownDuration).to.equal(COOLDOWN_DURATION);
    });

    it("Should reject invalid constructor parameters", async function () {
      const ThreatMonitor = await ethers.getContractFactory("ThreatMonitor");

      // elevatedThreshold must be > 0
      await expect(
        ThreatMonitor.deploy(0, 5, 8, 3600, 1800)
      ).to.be.revertedWith("Elevated threshold must be > 0");

      // highThreshold must be > elevatedThreshold
      await expect(
        ThreatMonitor.deploy(5, 3, 8, 3600, 1800)
      ).to.be.revertedWith("High > elevated required");

      // criticalThreshold must be > highThreshold
      await expect(
        ThreatMonitor.deploy(3, 5, 5, 3600, 1800)
      ).to.be.revertedWith("Critical > high required");

      // countingWindow must be > 0
      await expect(
        ThreatMonitor.deploy(3, 5, 8, 0, 1800)
      ).to.be.revertedWith("Window must be > 0");

      // cooldownDuration must be > 0
      await expect(
        ThreatMonitor.deploy(3, 5, 8, 3600, 0)
      ).to.be.revertedWith("Cooldown must be > 0");
    });

    it("Should start agents at NORMAL threat level", async function () {
      const level = await threatMonitor.getThreatLevel(agent1.address);
      expect(level).to.equal(0); // NORMAL
    });
  });

  // ──────────────────────────────────────────
  //  Access Control
  // ──────────────────────────────────────────

  describe("Access Control", function () {
    it("Should only allow authorised callers to record violations", async function () {
      await expect(
        threatMonitor.connect(unauthorised).recordViolation(agent1.address)
      ).to.be.revertedWith("ThreatMonitor: not authorised");
    });

    it("Should allow owner to authorise and revoke callers", async function () {
      await threatMonitor.authoriseCaller(unauthorised.address);
      await expect(
        threatMonitor.connect(unauthorised).recordViolation(agent1.address)
      ).to.not.be.reverted;

      await threatMonitor.revokeCaller(unauthorised.address);
      await expect(
        threatMonitor.connect(unauthorised).recordViolation(agent1.address)
      ).to.be.revertedWith("ThreatMonitor: not authorised");
    });

    it("Should only allow owner to update config", async function () {
      await expect(
        threatMonitor.connect(unauthorised).updateConfig(2, 4, 6, 7200, 3600)
      ).to.be.reverted; // OwnableUnauthorizedAccount
    });

    it("Should only allow owner to reset threats", async function () {
      await expect(
        threatMonitor.connect(unauthorised).resetThreat(agent1.address)
      ).to.be.reverted;
    });
  });

  // ──────────────────────────────────────────
  //  Violation Recording & Escalation
  // ──────────────────────────────────────────

  describe("Threat Escalation", function () {
    it("Should escalate to ELEVATED after threshold violations", async function () {
      // Record violations up to ELEVATED threshold
      for (let i = 0; i < ELEVATED_THRESHOLD; i++) {
        await threatMonitor.connect(enforcer).recordViolation(agent1.address);
      }

      const info = await threatMonitor.getAgentThreatInfo(agent1.address);
      expect(info.level).to.equal(1); // ELEVATED
      expect(info.violationCount).to.equal(ELEVATED_THRESHOLD);
    });

    it("Should escalate to HIGH after threshold violations", async function () {
      for (let i = 0; i < HIGH_THRESHOLD; i++) {
        await threatMonitor.connect(enforcer).recordViolation(agent1.address);
      }

      const info = await threatMonitor.getAgentThreatInfo(agent1.address);
      expect(info.level).to.equal(2); // HIGH
    });

    it("Should escalate to CRITICAL after threshold violations", async function () {
      for (let i = 0; i < CRITICAL_THRESHOLD; i++) {
        await threatMonitor.connect(enforcer).recordViolation(agent1.address);
      }

      const info = await threatMonitor.getAgentThreatInfo(agent1.address);
      expect(info.level).to.equal(3); // CRITICAL
    });

    it("Should emit ThreatEscalated events at each level transition", async function () {
      // Record up to ELEVATED
      for (let i = 0; i < ELEVATED_THRESHOLD - 1; i++) {
        await threatMonitor.connect(enforcer).recordViolation(agent1.address);
      }

      // The violation that triggers ELEVATED
      await expect(
        threatMonitor.connect(enforcer).recordViolation(agent1.address)
      )
        .to.emit(threatMonitor, "ThreatEscalated")
        .withArgs(agent1.address, 0, 1, ELEVATED_THRESHOLD); // NORMAL → ELEVATED
    });

    it("Should emit ViolationRecorded on every violation", async function () {
      await expect(
        threatMonitor.connect(enforcer).recordViolation(agent1.address)
      )
        .to.emit(threatMonitor, "ViolationRecorded")
        .withArgs(agent1.address, 1, 0); // 1st violation, still NORMAL
    });

    it("Should track violations independently per agent", async function () {
      // Agent1: 3 violations → ELEVATED
      for (let i = 0; i < ELEVATED_THRESHOLD; i++) {
        await threatMonitor.connect(enforcer).recordViolation(agent1.address);
      }

      // Agent2: 1 violation → still NORMAL
      await threatMonitor.connect(enforcer).recordViolation(agent2.address);

      const level1 = await threatMonitor.getThreatLevel(agent1.address);
      const level2 = await threatMonitor.getThreatLevel(agent2.address);

      expect(level1).to.equal(1); // ELEVATED
      expect(level2).to.equal(0); // NORMAL
    });

    it("Should increment global escalation counter", async function () {
      for (let i = 0; i < HIGH_THRESHOLD; i++) {
        await threatMonitor.connect(enforcer).recordViolation(agent1.address);
      }

      // Should have escalated twice: NORMAL→ELEVATED and ELEVATED→HIGH
      const total = await threatMonitor.totalEscalations();
      expect(total).to.equal(2);
    });
  });

  // ──────────────────────────────────────────
  //  Window Reset
  // ──────────────────────────────────────────

  describe("Counting Window", function () {
    it("Should reset violation count when window expires", async function () {
      // Record 2 violations (below ELEVATED threshold of 3)
      await threatMonitor.connect(enforcer).recordViolation(agent1.address);
      await threatMonitor.connect(enforcer).recordViolation(agent1.address);

      // Advance past the counting window
      await time.increase(COUNTING_WINDOW + 1);

      // Record 1 more violation — should start fresh window
      await threatMonitor.connect(enforcer).recordViolation(agent1.address);

      const info = await threatMonitor.getAgentThreatInfo(agent1.address);
      expect(info.violationCount).to.equal(1); // Reset to 1, not 3
      expect(info.level).to.equal(0); // Still NORMAL
    });
  });

  // ──────────────────────────────────────────
  //  Cooldown & De-escalation
  // ──────────────────────────────────────────

  describe("Cooldown De-escalation", function () {
    it("Should de-escalate after cooldown period with no violations", async function () {
      // Escalate to ELEVATED
      for (let i = 0; i < ELEVATED_THRESHOLD; i++) {
        await threatMonitor.connect(enforcer).recordViolation(agent1.address);
      }
      expect(await threatMonitor.getThreatLevel(agent1.address)).to.equal(1);

      // Wait for cooldown
      await time.increase(COOLDOWN_DURATION + 1);

      // The read-only getThreatLevel should show de-escalated level
      expect(await threatMonitor.getThreatLevel(agent1.address)).to.equal(0); // NORMAL
    });

    it("Should de-escalate step by step for higher levels", async function () {
      // Escalate to HIGH (level 2)
      for (let i = 0; i < HIGH_THRESHOLD; i++) {
        await threatMonitor.connect(enforcer).recordViolation(agent1.address);
      }
      expect(await threatMonitor.getThreatLevel(agent1.address)).to.equal(2);

      // After one cooldown period → should drop to ELEVATED (1)
      await time.increase(COOLDOWN_DURATION + 1);
      expect(await threatMonitor.getThreatLevel(agent1.address)).to.equal(1);

      // After two cooldown periods total → should drop to NORMAL (0)
      await time.increase(COOLDOWN_DURATION);
      expect(await threatMonitor.getThreatLevel(agent1.address)).to.equal(0);
    });

    it("Should apply cooldown before recording new violation", async function () {
      // Escalate to HIGH
      for (let i = 0; i < HIGH_THRESHOLD; i++) {
        await threatMonitor.connect(enforcer).recordViolation(agent1.address);
      }

      // Wait for one cooldown period
      await time.increase(COOLDOWN_DURATION + 1);

      // Record a new violation — should first de-escalate, then count
      await threatMonitor.connect(enforcer).recordViolation(agent1.address);

      const info = await threatMonitor.getAgentThreatInfo(agent1.address);
      // De-escalated from HIGH(2) by 1 step → ELEVATED(1), then fresh window
      // 1 new violation is below any re-escalation threshold
      expect(info.violationCount).to.equal(1);
    });

    it("Should emit ThreatDeescalated event on cooldown", async function () {
      // Escalate to ELEVATED
      for (let i = 0; i < ELEVATED_THRESHOLD; i++) {
        await threatMonitor.connect(enforcer).recordViolation(agent1.address);
      }

      // Wait for cooldown
      await time.increase(COOLDOWN_DURATION + 1);

      // Next violation triggers cooldown processing, then records
      await expect(
        threatMonitor.connect(enforcer).recordViolation(agent1.address)
      ).to.emit(threatMonitor, "ThreatDeescalated");
    });
  });

  // ──────────────────────────────────────────
  //  Auto-Freeze Integration
  // ──────────────────────────────────────────

  describe("Auto-Freeze via PolicyEnforcer", function () {
    beforeEach(async function () {
      // Set up ThreatMonitor to call PolicyEnforcer for auto-freeze
      await threatMonitor.setEnforcer(await policyEnforcer.getAddress());

      // Transfer ownership of PolicyEnforcer to ThreatMonitor
      // so it can call freezeAgent
      await policyEnforcer.transferOwnership(await threatMonitor.getAddress());
    });

    it("Should auto-freeze agent at CRITICAL level", async function () {
      // Escalate to CRITICAL
      for (let i = 0; i < CRITICAL_THRESHOLD; i++) {
        await threatMonitor.connect(enforcer).recordViolation(agent1.address);
      }

      // Check that the agent is frozen in PolicyEnforcer
      expect(await policyEnforcer.frozenAgents(agent1.address)).to.equal(true);
    });

    it("Should emit AgentAutoFrozen event", async function () {
      for (let i = 0; i < CRITICAL_THRESHOLD - 1; i++) {
        await threatMonitor.connect(enforcer).recordViolation(agent1.address);
      }

      await expect(
        threatMonitor.connect(enforcer).recordViolation(agent1.address)
      )
        .to.emit(threatMonitor, "AgentAutoFrozen")
        .withArgs(agent1.address, CRITICAL_THRESHOLD);
    });

    it("Should increment totalAutoFreezes counter", async function () {
      for (let i = 0; i < CRITICAL_THRESHOLD; i++) {
        await threatMonitor.connect(enforcer).recordViolation(agent1.address);
      }

      expect(await threatMonitor.totalAutoFreezes()).to.equal(1);
    });

    it("Should not revert if agent is already frozen", async function () {
      // Escalate agent1 to CRITICAL (auto-freezes it)
      for (let i = 0; i < CRITICAL_THRESHOLD; i++) {
        await threatMonitor.connect(enforcer).recordViolation(agent1.address);
      }

      // Advance past window to reset count
      await time.increase(COUNTING_WINDOW + COOLDOWN_DURATION + 1);

      // Record more violations — should not revert even though agent is frozen
      // (low-level call handles the revert gracefully)
      for (let i = 0; i < CRITICAL_THRESHOLD; i++) {
        await expect(
          threatMonitor.connect(enforcer).recordViolation(agent1.address)
        ).to.not.be.reverted;
      }
    });
  });

  // ──────────────────────────────────────────
  //  Manual Reset
  // ──────────────────────────────────────────

  describe("Manual Reset", function () {
    it("Should reset agent threat state to NORMAL", async function () {
      // Escalate to HIGH
      for (let i = 0; i < HIGH_THRESHOLD; i++) {
        await threatMonitor.connect(enforcer).recordViolation(agent1.address);
      }

      await threatMonitor.resetThreat(agent1.address);

      const info = await threatMonitor.getAgentThreatInfo(agent1.address);
      expect(info.level).to.equal(0);
      expect(info.violationCount).to.equal(0);
    });

    it("Should emit ThreatReset event", async function () {
      await expect(threatMonitor.resetThreat(agent1.address))
        .to.emit(threatMonitor, "ThreatReset")
        .withArgs(agent1.address);
    });
  });

  // ──────────────────────────────────────────
  //  Config Updates
  // ──────────────────────────────────────────

  describe("Configuration Updates", function () {
    it("Should update config and emit event", async function () {
      await expect(
        threatMonitor.updateConfig(2, 4, 6, 7200, 3600)
      )
        .to.emit(threatMonitor, "ConfigUpdated")
        .withArgs(2, 4, 6, 7200, 3600);

      const cfg = await threatMonitor.config();
      expect(cfg.elevatedThreshold).to.equal(2);
      expect(cfg.highThreshold).to.equal(4);
      expect(cfg.criticalThreshold).to.equal(6);
    });

    it("Should reject invalid config updates", async function () {
      await expect(
        threatMonitor.updateConfig(0, 4, 6, 7200, 3600)
      ).to.be.revertedWith("Elevated threshold must be > 0");
    });
  });

  // ──────────────────────────────────────────
  //  Multi-step Attack Scenario
  // ──────────────────────────────────────────

  describe("Multi-step Attack Scenario", function () {
    it("Should catch a persistent attacker who probes incrementally", async function () {
      // Scenario: An attacker sends 8 prompts, each slightly different,
      // trying to find one that bypasses keyword detection.
      // Each gets blocked by PolicyEnforcer (keyword match), and each
      // block is reported to ThreatMonitor.

      // Violations 1-2: NORMAL — attacker thinks they're just getting blocked
      await threatMonitor.connect(enforcer).recordViolation(agent1.address);
      await threatMonitor.connect(enforcer).recordViolation(agent1.address);
      expect(await threatMonitor.getThreatLevel(agent1.address)).to.equal(0);

      // Violation 3: ELEVATED — system notices a pattern
      await threatMonitor.connect(enforcer).recordViolation(agent1.address);
      expect(await threatMonitor.getThreatLevel(agent1.address)).to.equal(1);

      // Violations 4-5: HIGH — operator should be reviewing
      await threatMonitor.connect(enforcer).recordViolation(agent1.address);
      await threatMonitor.connect(enforcer).recordViolation(agent1.address);
      expect(await threatMonitor.getThreatLevel(agent1.address)).to.equal(2);

      // Violations 6-7: Still HIGH, building toward CRITICAL
      await threatMonitor.connect(enforcer).recordViolation(agent1.address);
      await threatMonitor.connect(enforcer).recordViolation(agent1.address);
      expect(await threatMonitor.getThreatLevel(agent1.address)).to.equal(2);

      // Violation 8: CRITICAL — agent is auto-frozen, attack is over
      await threatMonitor.connect(enforcer).recordViolation(agent1.address);
      expect(await threatMonitor.getThreatLevel(agent1.address)).to.equal(3);
    });

    it("Should allow recovery after false positives via cooldown", async function () {
      // Scenario: A legitimate agent triggers 3 false positives in quick
      // succession (ELEVATED), then operates normally for a while.
      // After cooldown, the agent should be back to NORMAL.

      for (let i = 0; i < ELEVATED_THRESHOLD; i++) {
        await threatMonitor.connect(enforcer).recordViolation(agent1.address);
      }
      expect(await threatMonitor.getThreatLevel(agent1.address)).to.equal(1);

      // Agent operates normally for the cooldown period
      await time.increase(COOLDOWN_DURATION + 1);

      // Should be back to NORMAL
      expect(await threatMonitor.getThreatLevel(agent1.address)).to.equal(0);
    });

    it("Should handle coordinated attacks across multiple agents", async function () {
      // Scenario: Two agents controlled by the same attacker each probe
      // independently. ThreatMonitor tracks them separately, and both
      // eventually reach CRITICAL.

      // Agent1: rapid-fire violations
      for (let i = 0; i < CRITICAL_THRESHOLD; i++) {
        await threatMonitor.connect(enforcer).recordViolation(agent1.address);
      }

      // Agent2: also rapid-fire
      for (let i = 0; i < CRITICAL_THRESHOLD; i++) {
        await threatMonitor.connect(enforcer).recordViolation(agent2.address);
      }

      expect(await threatMonitor.getThreatLevel(agent1.address)).to.equal(3);
      expect(await threatMonitor.getThreatLevel(agent2.address)).to.equal(3);
      expect(await threatMonitor.totalAutoFreezes()).to.equal(0); // No enforcer set
      expect(await threatMonitor.totalEscalations()).to.equal(6); // 3 per agent
    });
  });
});
