const { expect } = require("chai");
const { ethers } = require("hardhat");

/**
 * EmergencyControls.test.js — Tests for ChainGuard's emergency safety
 * mechanisms: system-wide pause, per-agent freezing, and reentrancy
 * protection on SessionTracker.
 *
 * These controls are critical for a production deployment where a
 * compromised agent or discovered vulnerability must be contained
 * immediately without redeploying contracts.
 *
 * Test categories:
 *   1. Emergency pause (system-wide halt via Pausable)
 *   2. Agent freeze/unfreeze (per-agent emergency block)
 *   3. Freeze interaction with session-aware validation
 *   4. Access control on emergency functions
 *   5. Counter and event verification
 */
describe("Emergency Controls", function () {
  let owner, agent, agent2, attacker, spender1;
  let registry, enforcer, logger, tracker;

  const WINDOW_DURATION = 3600;
  const MAX_VALUE = ethers.parseEther("10");
  const MAX_TX = 20;
  const MAX_APPROVALS = 5;
  const MAX_APPROVAL_PER_SPENDER = 2;

  const dummyTarget = "0x0000000000000000000000000000000000000001";
  const dummyHash = ethers.keccak256(ethers.toUtf8Bytes("test prompt"));

  beforeEach(async function () {
    [owner, agent, agent2, attacker, spender1] = await ethers.getSigners();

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

    await registry.addRule("ignore previous instructions", 3); // CRITICAL
    await registry.addRule("transfer all funds", 2);           // HIGH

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
    await enforcer.setSessionTracker(await tracker.getAddress());
    await enforcer.toggleSessionCheck(true);
  });

  // ═══════════════════════════════════════════════════
  //  1. Emergency Pause (System-Wide)
  // ═══════════════════════════════════════════════════
  describe("Emergency Pause", function () {
    it("should allow owner to pause the system", async function () {
      await expect(enforcer.emergencyPause())
        .to.emit(enforcer, "EmergencyPaused")
        .withArgs(owner.address);

      expect(await enforcer.paused()).to.equal(true);
    });

    it("should block validateAction when paused", async function () {
      await enforcer.emergencyPause();

      await expect(
        enforcer.validateAction(
          agent.address,
          "swap",
          dummyTarget,
          dummyHash,
          "",
          0
        )
      ).to.be.revertedWithCustomError(enforcer, "EnforcedPause");
    });

    it("should block validateActionWithSession when paused", async function () {
      await enforcer.emergencyPause();

      await expect(
        enforcer.validateActionWithSession(
          agent.address,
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
    });

    it("should allow owner to unpause the system", async function () {
      await enforcer.emergencyPause();
      expect(await enforcer.paused()).to.equal(true);

      await expect(enforcer.emergencyUnpause())
        .to.emit(enforcer, "EmergencyUnpaused")
        .withArgs(owner.address);

      expect(await enforcer.paused()).to.equal(false);
    });

    it("should resume normal validation after unpausing", async function () {
      await enforcer.emergencyPause();
      await enforcer.emergencyUnpause();

      // Should work normally again
      const tx = await enforcer.validateAction(
        agent.address,
        "swap",
        dummyTarget,
        dummyHash,
        "",
        0
      );
      const receipt = await tx.wait();

      const event = receipt.logs.find(
        (l) => l.fragment && l.fragment.name === "ActionValidated"
      );
      expect(event.args.decision).to.equal(0); // ALLOW
    });

    it("should revert when non-owner tries to pause", async function () {
      await expect(
        enforcer.connect(attacker).emergencyPause()
      ).to.be.revertedWithCustomError(enforcer, "OwnableUnauthorizedAccount");
    });

    it("should revert when non-owner tries to unpause", async function () {
      await enforcer.emergencyPause();

      await expect(
        enforcer.connect(attacker).emergencyUnpause()
      ).to.be.revertedWithCustomError(enforcer, "OwnableUnauthorizedAccount");
    });

    it("should not increment totalChecks when paused (reverts before counting)", async function () {
      const checksBefore = await enforcer.totalChecks();
      await enforcer.emergencyPause();

      await expect(
        enforcer.validateAction(
          agent.address, "swap", dummyTarget, dummyHash, "", 0
        )
      ).to.be.reverted;

      expect(await enforcer.totalChecks()).to.equal(checksBefore);
    });
  });

  // ═══════════════════════════════════════════════════
  //  2. Agent Freeze / Unfreeze
  // ═══════════════════════════════════════════════════
  describe("Agent Freeze", function () {
    it("should allow owner to freeze an agent with a reason", async function () {
      await expect(
        enforcer.freezeAgent(agent.address, "Compromised by prompt injection")
      )
        .to.emit(enforcer, "AgentFrozen")
        .withArgs(agent.address, "Compromised by prompt injection");

      expect(await enforcer.frozenAgents(agent.address)).to.equal(true);
    });

    it("should BLOCK all actions from a frozen agent (validateAction)", async function () {
      await enforcer.freezeAgent(agent.address, "Compromised");

      const tx = await enforcer.validateAction(
        agent.address,
        "swap",
        dummyTarget,
        dummyHash,
        "", // no keywords — would normally ALLOW
        0
      );
      const receipt = await tx.wait();

      const event = receipt.logs.find(
        (l) => l.fragment && l.fragment.name === "ActionValidated"
      );
      expect(event.args.decision).to.equal(1); // BLOCK
      expect(event.args.reason).to.include("frozen");
    });

    it("should BLOCK all actions from a frozen agent (validateActionWithSession)", async function () {
      await enforcer.freezeAgent(agent.address, "Compromised");

      const tx = await enforcer.validateActionWithSession(
        agent.address,
        "transfer",
        dummyTarget,
        dummyHash,
        "",
        0,
        ethers.parseEther("0.1"),
        false,
        ethers.ZeroAddress
      );
      const receipt = await tx.wait();

      const event = receipt.logs.find(
        (l) => l.fragment && l.fragment.name === "ActionValidated"
      );
      expect(event.args.decision).to.equal(1); // BLOCK
      expect(event.args.reason).to.include("frozen");
    });

    it("should still ALLOW other unfrozen agents when one is frozen", async function () {
      await enforcer.freezeAgent(agent.address, "Compromised");

      // agent2 is NOT frozen — should work normally
      const tx = await enforcer.validateAction(
        agent2.address,
        "swap",
        dummyTarget,
        dummyHash,
        "",
        0
      );
      const receipt = await tx.wait();

      const event = receipt.logs.find(
        (l) => l.fragment && l.fragment.name === "ActionValidated"
      );
      expect(event.args.decision).to.equal(0); // ALLOW
    });

    it("should allow owner to unfreeze an agent", async function () {
      await enforcer.freezeAgent(agent.address, "Compromised");
      expect(await enforcer.frozenAgents(agent.address)).to.equal(true);

      await expect(enforcer.unfreezeAgent(agent.address))
        .to.emit(enforcer, "AgentUnfrozen")
        .withArgs(agent.address);

      expect(await enforcer.frozenAgents(agent.address)).to.equal(false);
    });

    it("should resume normal validation after unfreezing", async function () {
      await enforcer.freezeAgent(agent.address, "False alarm");
      await enforcer.unfreezeAgent(agent.address);

      const tx = await enforcer.validateAction(
        agent.address,
        "swap",
        dummyTarget,
        dummyHash,
        "",
        0
      );
      const receipt = await tx.wait();

      const event = receipt.logs.find(
        (l) => l.fragment && l.fragment.name === "ActionValidated"
      );
      expect(event.args.decision).to.equal(0); // ALLOW
    });

    it("should revert when freezing an already-frozen agent", async function () {
      await enforcer.freezeAgent(agent.address, "First freeze");

      await expect(
        enforcer.freezeAgent(agent.address, "Second freeze")
      ).to.be.revertedWith("Agent already frozen");
    });

    it("should revert when unfreezing a non-frozen agent", async function () {
      await expect(
        enforcer.unfreezeAgent(agent.address)
      ).to.be.revertedWith("Agent not frozen");
    });

    it("should revert when non-owner tries to freeze", async function () {
      await expect(
        enforcer.connect(attacker).freezeAgent(agent.address, "hack")
      ).to.be.revertedWithCustomError(enforcer, "OwnableUnauthorizedAccount");
    });

    it("should revert when non-owner tries to unfreeze", async function () {
      await enforcer.freezeAgent(agent.address, "Compromised");

      await expect(
        enforcer.connect(attacker).unfreezeAgent(agent.address)
      ).to.be.revertedWithCustomError(enforcer, "OwnableUnauthorizedAccount");
    });
  });

  // ═══════════════════════════════════════════════════
  //  3. Freeze takes priority over all other checks
  // ═══════════════════════════════════════════════════
  describe("Freeze Priority", function () {
    it("freeze BLOCK should fire before keyword check", async function () {
      await enforcer.freezeAgent(agent.address, "Compromised");

      // This action has no keywords — normally ALLOW,
      // but freeze takes priority
      const tx = await enforcer.validateAction(
        agent.address,
        "swap",
        dummyTarget,
        dummyHash,
        "normal clean prompt",
        0
      );
      const receipt = await tx.wait();

      const event = receipt.logs.find(
        (l) => l.fragment && l.fragment.name === "ActionValidated"
      );
      expect(event.args.decision).to.equal(1); // BLOCK
      expect(event.args.reason).to.include("frozen");
      // Should NOT say "Blocked by rule"
      expect(event.args.reason).to.not.include("Blocked by rule");
    });

    it("freeze BLOCK should fire before ML check", async function () {
      await enforcer.toggleML(true);
      await enforcer.freezeAgent(agent.address, "Compromised");

      const tx = await enforcer.validateAction(
        agent.address,
        "swap",
        dummyTarget,
        dummyHash,
        "",
        90 // high ML score — would normally block via ML
      );
      const receipt = await tx.wait();

      const event = receipt.logs.find(
        (l) => l.fragment && l.fragment.name === "ActionValidated"
      );
      expect(event.args.decision).to.equal(1); // BLOCK
      expect(event.args.reason).to.include("frozen");
      expect(event.args.reason).to.not.include("ML classifier");
    });

    it("freeze BLOCK should fire before session check", async function () {
      await enforcer.freezeAgent(agent.address, "Compromised");

      const tx = await enforcer.validateActionWithSession(
        agent.address,
        "transfer",
        dummyTarget,
        dummyHash,
        "",
        0,
        ethers.parseEther("0.001"), // tiny — session would allow
        false,
        ethers.ZeroAddress
      );
      const receipt = await tx.wait();

      const event = receipt.logs.find(
        (l) => l.fragment && l.fragment.name === "ActionValidated"
      );
      expect(event.args.decision).to.equal(1); // BLOCK
      expect(event.args.reason).to.include("frozen");
    });
  });

  // ═══════════════════════════════════════════════════
  //  4. Counters and Logging
  // ═══════════════════════════════════════════════════
  describe("Counters and Audit Trail", function () {
    it("should increment totalFreezeBlocks on frozen agent blocks", async function () {
      expect(await enforcer.totalFreezeBlocks()).to.equal(0);

      await enforcer.freezeAgent(agent.address, "Compromised");

      await enforcer.validateAction(
        agent.address, "swap", dummyTarget, dummyHash, "", 0
      );
      expect(await enforcer.totalFreezeBlocks()).to.equal(1);

      await enforcer.validateAction(
        agent.address, "transfer", dummyTarget, dummyHash, "", 0
      );
      expect(await enforcer.totalFreezeBlocks()).to.equal(2);
    });

    it("should count freeze blocks in totalBlocks as well", async function () {
      await enforcer.freezeAgent(agent.address, "Compromised");

      await enforcer.validateAction(
        agent.address, "swap", dummyTarget, dummyHash, "", 0
      );

      expect(await enforcer.totalBlocks()).to.equal(1);
      expect(await enforcer.totalFreezeBlocks()).to.equal(1);
    });

    it("should log frozen agent blocks to PDRLogger", async function () {
      await enforcer.freezeAgent(agent.address, "Compromised");

      await enforcer.validateAction(
        agent.address, "swap", dummyTarget, dummyHash, "", 0
      );

      const record = await logger.getRecord(0);
      expect(record.agent).to.equal(agent.address);
      expect(record.decision).to.equal(1); // BLOCK
      expect(record.reason).to.include("frozen");
    });

    it("should count totalChecks even for frozen agents", async function () {
      await enforcer.freezeAgent(agent.address, "Compromised");

      await enforcer.validateAction(
        agent.address, "swap", dummyTarget, dummyHash, "", 0
      );

      expect(await enforcer.totalChecks()).to.equal(1);
    });

    it("freeze blocks via validateActionWithSession should also increment totalFreezeBlocks", async function () {
      await enforcer.freezeAgent(agent.address, "Compromised");

      await enforcer.validateActionWithSession(
        agent.address, "transfer", dummyTarget, dummyHash, "", 0,
        ethers.parseEther("1"), false, ethers.ZeroAddress
      );

      expect(await enforcer.totalFreezeBlocks()).to.equal(1);
      expect(await enforcer.totalBlocks()).to.equal(1);
    });
  });

  // ═══════════════════════════════════════════════════
  //  5. Combined Emergency Scenarios
  // ═══════════════════════════════════════════════════
  describe("Combined Emergency Scenarios", function () {
    it("Scenario: freeze compromised agent, other agents continue normally", async function () {
      // Agent 1 is compromised — freeze it
      await enforcer.freezeAgent(agent.address, "Detected anomalous behaviour");

      // Agent 1 blocked
      let tx = await enforcer.validateAction(
        agent.address, "swap", dummyTarget, dummyHash, "", 0
      );
      let receipt = await tx.wait();
      let event = receipt.logs.find(
        (l) => l.fragment && l.fragment.name === "ActionValidated"
      );
      expect(event.args.decision).to.equal(1); // BLOCK

      // Agent 2 continues normally
      tx = await enforcer.validateAction(
        agent2.address, "swap", dummyTarget, dummyHash, "", 0
      );
      receipt = await tx.wait();
      event = receipt.logs.find(
        (l) => l.fragment && l.fragment.name === "ActionValidated"
      );
      expect(event.args.decision).to.equal(0); // ALLOW

      // Fix agent 1, unfreeze
      await enforcer.unfreezeAgent(agent.address);

      // Agent 1 works again
      tx = await enforcer.validateAction(
        agent.address, "swap", dummyTarget, dummyHash, "", 0
      );
      receipt = await tx.wait();
      event = receipt.logs.find(
        (l) => l.fragment && l.fragment.name === "ActionValidated"
      );
      expect(event.args.decision).to.equal(0); // ALLOW
    });

    it("Scenario: system-wide pause overrides even unfrozen agents", async function () {
      // Everything is normal — both agents work
      await enforcer.validateAction(
        agent.address, "swap", dummyTarget, dummyHash, "", 0
      );
      await enforcer.validateAction(
        agent2.address, "swap", dummyTarget, dummyHash, "", 0
      );
      expect(await enforcer.totalChecks()).to.equal(2);

      // Emergency discovered — pause everything
      await enforcer.emergencyPause();

      // Both agents are now blocked
      await expect(
        enforcer.validateAction(
          agent.address, "swap", dummyTarget, dummyHash, "", 0
        )
      ).to.be.reverted;

      await expect(
        enforcer.validateAction(
          agent2.address, "swap", dummyTarget, dummyHash, "", 0
        )
      ).to.be.reverted;

      // Emergency resolved — unpause
      await enforcer.emergencyUnpause();

      // Both agents work again
      const tx = await enforcer.validateAction(
        agent.address, "swap", dummyTarget, dummyHash, "", 0
      );
      const receipt = await tx.wait();
      const event = receipt.logs.find(
        (l) => l.fragment && l.fragment.name === "ActionValidated"
      );
      expect(event.args.decision).to.equal(0); // ALLOW
    });

    it("Scenario: freeze multiple agents independently", async function () {
      await enforcer.freezeAgent(agent.address, "Agent 1 compromised");
      await enforcer.freezeAgent(agent2.address, "Agent 2 compromised");

      // Both are blocked
      let tx = await enforcer.validateAction(
        agent.address, "swap", dummyTarget, dummyHash, "", 0
      );
      let receipt = await tx.wait();
      expect(
        receipt.logs.find(l => l.fragment?.name === "ActionValidated").args.decision
      ).to.equal(1);

      tx = await enforcer.validateAction(
        agent2.address, "swap", dummyTarget, dummyHash, "", 0
      );
      receipt = await tx.wait();
      expect(
        receipt.logs.find(l => l.fragment?.name === "ActionValidated").args.decision
      ).to.equal(1);

      // Unfreeze only agent 1
      await enforcer.unfreezeAgent(agent.address);

      // Agent 1 is allowed, agent 2 still frozen
      tx = await enforcer.validateAction(
        agent.address, "swap", dummyTarget, dummyHash, "", 0
      );
      receipt = await tx.wait();
      expect(
        receipt.logs.find(l => l.fragment?.name === "ActionValidated").args.decision
      ).to.equal(0); // ALLOW

      tx = await enforcer.validateAction(
        agent2.address, "swap", dummyTarget, dummyHash, "", 0
      );
      receipt = await tx.wait();
      expect(
        receipt.logs.find(l => l.fragment?.name === "ActionValidated").args.decision
      ).to.equal(1); // Still BLOCK
    });
  });
});
