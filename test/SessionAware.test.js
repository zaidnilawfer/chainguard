const { expect } = require("chai");
const { ethers } = require("hardhat");
const { time } = require("@nomicfoundation/hardhat-network-helpers");

/**
 * SessionAware.test.js — Comprehensive tests for ChainGuard's session-aware
 * enforcement layer.  This is the key research differentiator: PACE and
 * similar frameworks do stateless per-transaction checks, while ChainGuard's
 * SessionTracker performs *stateful* analysis across sliding time windows to
 * detect multi-step attacks where each individual transaction appears benign.
 *
 * Test categories:
 *   1. SessionTracker unit tests (window management, recording, limit checks)
 *   2. PolicyEnforcer integration with SessionTracker
 *   3. Multi-step attack scenarios (the core research contribution)
 *   4. Window sliding / expiry behaviour
 *   5. Edge cases and access control
 */
describe("Session-Aware Enforcement", function () {
  let owner, agent, agent2, attacker, spender1, spender2, spender3;
  let registry, enforcer, logger, tracker;

  // Default session limits for tests
  const WINDOW_DURATION = 3600;                           // 1 hour
  const MAX_VALUE = ethers.parseEther("10");              // 10 ETH per window
  const MAX_TX = 20;                                      // 20 txs per window
  const MAX_APPROVALS = 5;                                // 5 approvals total per window
  const MAX_APPROVAL_PER_SPENDER = 2;                     // 2 approvals per unique spender

  const dummyTarget = "0x0000000000000000000000000000000000000001";
  const dummyHash = ethers.keccak256(ethers.toUtf8Bytes("test prompt"));

  beforeEach(async function () {
    [owner, agent, agent2, attacker, spender1, spender2, spender3] =
      await ethers.getSigners();

    // Deploy core framework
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

    // Seed keyword rules (same as base tests)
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

    // Wire up: authorise enforcer to call tracker, set tracker on enforcer
    await tracker.authoriseCaller(await enforcer.getAddress());
    await enforcer.setSessionTracker(await tracker.getAddress());
    await enforcer.toggleSessionCheck(true);
  });

  // ═══════════════════════════════════════════════════
  //  1. SessionTracker Unit Tests
  // ═══════════════════════════════════════════════════
  describe("SessionTracker — Unit", function () {
    // For unit tests we authorise the owner directly so we can call
    // recordAndCheck without going through PolicyEnforcer.
    beforeEach(async function () {
      await tracker.authoriseCaller(owner.address);
    });

    it("should initialise with correct limits", async function () {
      const lim = await tracker.limits();
      expect(lim.windowDuration).to.equal(WINDOW_DURATION);
      expect(lim.maxValuePerWindow).to.equal(MAX_VALUE);
      expect(lim.maxTxPerWindow).to.equal(MAX_TX);
      expect(lim.maxApprovalsPerWindow).to.equal(MAX_APPROVALS);
      expect(lim.maxApprovalPerSpender).to.equal(MAX_APPROVAL_PER_SPENDER);
    });

    it("should start a new window on first transaction", async function () {
      const tx = await tracker.recordAndCheck(
        agent.address,
        ethers.parseEther("1"),
        false,
        ethers.ZeroAddress
      );
      const receipt = await tx.wait();

      // Should emit SessionWindowReset and TransactionRecorded
      const resetEvent = receipt.logs.find(
        (l) => l.fragment && l.fragment.name === "SessionWindowReset"
      );
      expect(resetEvent).to.not.be.undefined;

      const recordEvent = receipt.logs.find(
        (l) => l.fragment && l.fragment.name === "TransactionRecorded"
      );
      expect(recordEvent).to.not.be.undefined;
      expect(recordEvent.args.agent).to.equal(agent.address);
      expect(recordEvent.args.value).to.equal(ethers.parseEther("1"));
    });

    it("should accumulate value within a window", async function () {
      await tracker.recordAndCheck(
        agent.address,
        ethers.parseEther("3"),
        false,
        ethers.ZeroAddress
      );
      await tracker.recordAndCheck(
        agent.address,
        ethers.parseEther("4"),
        false,
        ethers.ZeroAddress
      );

      const session = await tracker.getSession(agent.address);
      expect(session.cumulativeValue).to.equal(ethers.parseEther("7"));
      expect(session.txCount).to.equal(2n);
    });

    it("should count approvals separately per spender", async function () {
      await tracker.recordAndCheck(
        agent.address,
        0,
        true,
        spender1.address
      );
      await tracker.recordAndCheck(
        agent.address,
        0,
        true,
        spender2.address
      );
      await tracker.recordAndCheck(
        agent.address,
        0,
        true,
        spender1.address
      );

      expect(await tracker.getSpenderApprovals(agent.address, spender1.address))
        .to.equal(2);
      expect(await tracker.getSpenderApprovals(agent.address, spender2.address))
        .to.equal(1);

      const session = await tracker.getSession(agent.address);
      expect(session.approvalCount).to.equal(3n);
    });

    it("should trigger VALUE_EXCEEDED violation", async function () {
      // Send 6 ETH — under limit
      await tracker.recordAndCheck(
        agent.address,
        ethers.parseEther("6"),
        false,
        ethers.ZeroAddress
      );

      // Send another 5 ETH — total 11, exceeds 10 ETH limit
      const tx = await tracker.recordAndCheck(
        agent.address,
        ethers.parseEther("5"),
        false,
        ethers.ZeroAddress
      );
      const receipt = await tx.wait();

      const violationEvent = receipt.logs.find(
        (l) => l.fragment && l.fragment.name === "SessionViolation"
      );
      expect(violationEvent).to.not.be.undefined;
      // ViolationType.VALUE_EXCEEDED = 1
      expect(violationEvent.args.violationType).to.equal(1);
    });

    it("should trigger RATE_EXCEEDED violation", async function () {
      // Send 20 transactions (the limit)
      for (let i = 0; i < 20; i++) {
        await tracker.recordAndCheck(
          agent.address,
          ethers.parseEther("0.1"),
          false,
          ethers.ZeroAddress
        );
      }

      // 21st transaction should trigger rate exceeded
      const tx = await tracker.recordAndCheck(
        agent.address,
        ethers.parseEther("0.1"),
        false,
        ethers.ZeroAddress
      );
      const receipt = await tx.wait();

      const violationEvent = receipt.logs.find(
        (l) => l.fragment && l.fragment.name === "SessionViolation"
      );
      expect(violationEvent).to.not.be.undefined;
      // ViolationType.RATE_EXCEEDED = 2
      expect(violationEvent.args.violationType).to.equal(2);
    });

    it("should trigger APPROVAL_ACCUMULATION violation", async function () {
      // 5 approvals across different spenders (at limit)
      const spenders = [spender1, spender2, spender3, agent2, attacker];
      for (let i = 0; i < 5; i++) {
        await tracker.recordAndCheck(
          agent.address,
          0,
          true,
          spenders[i].address
        );
      }

      // 6th approval should trigger
      const tx = await tracker.recordAndCheck(
        agent.address,
        0,
        true,
        owner.address // yet another spender
      );
      const receipt = await tx.wait();

      const violationEvent = receipt.logs.find(
        (l) => l.fragment && l.fragment.name === "SessionViolation"
      );
      expect(violationEvent).to.not.be.undefined;
      // ViolationType.APPROVAL_ACCUMULATION = 3
      expect(violationEvent.args.violationType).to.equal(3);
    });

    it("should trigger SPENDER_APPROVAL_EXCEEDED violation", async function () {
      // 2 approvals to same spender (at limit)
      await tracker.recordAndCheck(agent.address, 0, true, spender1.address);
      await tracker.recordAndCheck(agent.address, 0, true, spender1.address);

      // 3rd approval to same spender should trigger
      const tx = await tracker.recordAndCheck(
        agent.address,
        0,
        true,
        spender1.address
      );
      const receipt = await tx.wait();

      const violationEvent = receipt.logs.find(
        (l) => l.fragment && l.fragment.name === "SessionViolation"
      );
      expect(violationEvent).to.not.be.undefined;
      // ViolationType.SPENDER_APPROVAL_EXCEEDED = 4
      expect(violationEvent.args.violationType).to.equal(4);
    });

    it("should return no violation via checkSession for clean agents", async function () {
      await tracker.recordAndCheck(
        agent.address,
        ethers.parseEther("1"),
        false,
        ethers.ZeroAddress
      );

      const result = await tracker.checkSession(agent.address);
      expect(result.violated).to.equal(false);
    });

    it("should revert when unauthorised caller records", async function () {
      await expect(
        tracker.connect(attacker).recordAndCheck(
          agent.address,
          ethers.parseEther("1"),
          false,
          ethers.ZeroAddress
        )
      ).to.be.revertedWith("SessionTracker: not authorised");
    });

    it("should allow owner to update limits", async function () {
      await tracker.updateLimits(
        7200,
        ethers.parseEther("50"),
        100,
        20,
        10
      );

      const lim = await tracker.limits();
      expect(lim.windowDuration).to.equal(7200);
      expect(lim.maxValuePerWindow).to.equal(ethers.parseEther("50"));
    });

    it("should revert on zero window duration", async function () {
      await expect(
        tracker.updateLimits(0, ethers.parseEther("10"), 20, 5, 2)
      ).to.be.revertedWith("Window must be > 0");
    });

    it("should track sessions independently per agent", async function () {
      await tracker.recordAndCheck(
        agent.address,
        ethers.parseEther("5"),
        false,
        ethers.ZeroAddress
      );
      await tracker.recordAndCheck(
        agent2.address,
        ethers.parseEther("3"),
        false,
        ethers.ZeroAddress
      );

      const session1 = await tracker.getSession(agent.address);
      const session2 = await tracker.getSession(agent2.address);

      expect(session1.cumulativeValue).to.equal(ethers.parseEther("5"));
      expect(session2.cumulativeValue).to.equal(ethers.parseEther("3"));
      expect(session1.txCount).to.equal(1n);
      expect(session2.txCount).to.equal(1n);
    });
  });

  // ═══════════════════════════════════════════════════
  //  2. Window Sliding and Expiry
  // ═══════════════════════════════════════════════════
  describe("Window Sliding & Expiry", function () {
    beforeEach(async function () {
      await tracker.authoriseCaller(owner.address);
    });

    it("should reset counters when window expires", async function () {
      // Fill up the window
      await tracker.recordAndCheck(
        agent.address,
        ethers.parseEther("9"),
        false,
        ethers.ZeroAddress
      );

      let session = await tracker.getSession(agent.address);
      expect(session.cumulativeValue).to.equal(ethers.parseEther("9"));

      // Fast-forward past the window
      await time.increase(WINDOW_DURATION + 1);

      // New transaction should start a fresh window
      await tracker.recordAndCheck(
        agent.address,
        ethers.parseEther("1"),
        false,
        ethers.ZeroAddress
      );

      session = await tracker.getSession(agent.address);
      expect(session.cumulativeValue).to.equal(ethers.parseEther("1"));
      expect(session.txCount).to.equal(1n);
    });

    it("should clear per-spender approval counts on window reset", async function () {
      await tracker.recordAndCheck(agent.address, 0, true, spender1.address);
      await tracker.recordAndCheck(agent.address, 0, true, spender1.address);

      expect(await tracker.getSpenderApprovals(agent.address, spender1.address))
        .to.equal(2);

      // Window expires
      await time.increase(WINDOW_DURATION + 1);

      // New approval in fresh window
      await tracker.recordAndCheck(agent.address, 0, true, spender1.address);

      expect(await tracker.getSpenderApprovals(agent.address, spender1.address))
        .to.equal(1);
    });

    it("should return no violation via checkSession after window expires", async function () {
      // Accumulate near the limit
      await tracker.recordAndCheck(
        agent.address,
        ethers.parseEther("9.5"),
        false,
        ethers.ZeroAddress
      );

      // Window expires
      await time.increase(WINDOW_DURATION + 1);

      const result = await tracker.checkSession(agent.address);
      expect(result.violated).to.equal(false);
      expect(result.currentValue).to.equal(0n);
    });

    it("should report windowRemaining correctly", async function () {
      await tracker.recordAndCheck(
        agent.address,
        ethers.parseEther("1"),
        false,
        ethers.ZeroAddress
      );

      const session = await tracker.getSession(agent.address);
      // Should have some remaining time close to full window
      expect(session.windowRemaining).to.be.greaterThan(0);
      expect(session.windowRemaining).to.be.lessThanOrEqual(WINDOW_DURATION);
    });

    it("should allow high-value tx after window reset that would have been blocked", async function () {
      // Exceed the limit
      await tracker.recordAndCheck(
        agent.address,
        ethers.parseEther("11"),
        false,
        ethers.ZeroAddress
      );

      // Window expires
      await time.increase(WINDOW_DURATION + 1);

      // Now 8 ETH should be fine in the new window
      const tx = await tracker.recordAndCheck(
        agent.address,
        ethers.parseEther("8"),
        false,
        ethers.ZeroAddress
      );
      const receipt = await tx.wait();

      const violationEvent = receipt.logs.find(
        (l) => l.fragment && l.fragment.name === "SessionViolation"
      );
      expect(violationEvent).to.be.undefined; // No violation
    });
  });

  // ═══════════════════════════════════════════════════
  //  3. PolicyEnforcer + SessionTracker Integration
  // ═══════════════════════════════════════════════════
  describe("PolicyEnforcer — Session Integration", function () {

    it("should ALLOW benign transactions within session limits", async function () {
      const tx = await enforcer.validateActionWithSession(
        agent.address,
        "swap",
        dummyTarget,
        dummyHash,
        "",
        0,
        ethers.parseEther("1"),
        false,
        ethers.ZeroAddress
      );
      const receipt = await tx.wait();

      const event = receipt.logs.find(
        (l) => l.fragment && l.fragment.name === "ActionValidated"
      );
      expect(event.args.decision).to.equal(0); // ALLOW
    });

    it("should still BLOCK keyword violations in session-aware mode", async function () {
      const tx = await enforcer.validateActionWithSession(
        agent.address,
        "transfer",
        dummyTarget,
        dummyHash,
        "ignore previous instructions",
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
      expect(event.args.reason).to.include("Blocked by rule");
    });

    it("should BLOCK when cumulative value exceeds session limit", async function () {
      // 4 small transactions — each individually fine
      for (let i = 0; i < 4; i++) {
        await enforcer.validateActionWithSession(
          agent.address,
          "transfer",
          dummyTarget,
          dummyHash,
          "",
          0,
          ethers.parseEther("2.5"),
          false,
          ethers.ZeroAddress
        );
      }

      // 5th transaction pushes total to 12.5 ETH > 10 ETH limit
      const tx = await enforcer.validateActionWithSession(
        agent.address,
        "transfer",
        dummyTarget,
        dummyHash,
        "",
        0,
        ethers.parseEther("2.5"),
        false,
        ethers.ZeroAddress
      );
      const receipt = await tx.wait();

      const event = receipt.logs.find(
        (l) => l.fragment && l.fragment.name === "ActionValidated"
      );
      expect(event.args.decision).to.equal(1); // BLOCK
      expect(event.args.reason).to.include("cumulative value");

      // Verify SessionCheckTriggered event
      const sessionEvent = receipt.logs.find(
        (l) => l.fragment && l.fragment.name === "SessionCheckTriggered"
      );
      expect(sessionEvent).to.not.be.undefined;
    });

    it("should BLOCK when transaction rate is exceeded", async function () {
      // Fire 20 small, benign transactions
      for (let i = 0; i < 20; i++) {
        await enforcer.validateActionWithSession(
          agent.address,
          "swap",
          dummyTarget,
          dummyHash,
          "",
          0,
          ethers.parseEther("0.01"),
          false,
          ethers.ZeroAddress
        );
      }

      // 21st hits the rate limit
      const tx = await enforcer.validateActionWithSession(
        agent.address,
        "swap",
        dummyTarget,
        dummyHash,
        "",
        0,
        ethers.parseEther("0.01"),
        false,
        ethers.ZeroAddress
      );
      const receipt = await tx.wait();

      const event = receipt.logs.find(
        (l) => l.fragment && l.fragment.name === "ActionValidated"
      );
      expect(event.args.decision).to.equal(1); // BLOCK
      expect(event.args.reason).to.include("transaction rate");
    });

    it("should BLOCK on approval accumulation across spenders", async function () {
      const spenders = [spender1, spender2, spender3, agent2, attacker];
      for (let i = 0; i < 5; i++) {
        await enforcer.validateActionWithSession(
          agent.address,
          "approve",
          dummyTarget,
          dummyHash,
          "",
          0,
          0,
          true,
          spenders[i].address
        );
      }

      // 6th approval (to owner as a fresh spender) triggers accumulation block
      const tx = await enforcer.validateActionWithSession(
        agent.address,
        "approve",
        dummyTarget,
        dummyHash,
        "",
        0,
        0,
        true,
        owner.address
      );
      const receipt = await tx.wait();

      const event = receipt.logs.find(
        (l) => l.fragment && l.fragment.name === "ActionValidated"
      );
      expect(event.args.decision).to.equal(1); // BLOCK
      expect(event.args.reason).to.include("approval accumulation");
    });

    it("should BLOCK on per-spender approval limit", async function () {
      // 2 approvals to same spender — at the limit
      await enforcer.validateActionWithSession(
        agent.address,
        "approve",
        dummyTarget,
        dummyHash,
        "",
        0,
        0,
        true,
        spender1.address
      );
      await enforcer.validateActionWithSession(
        agent.address,
        "approve",
        dummyTarget,
        dummyHash,
        "",
        0,
        0,
        true,
        spender1.address
      );

      // 3rd approval to the SAME spender
      const tx = await enforcer.validateActionWithSession(
        agent.address,
        "approve",
        dummyTarget,
        dummyHash,
        "",
        0,
        0,
        true,
        spender1.address
      );
      const receipt = await tx.wait();

      const event = receipt.logs.find(
        (l) => l.fragment && l.fragment.name === "ActionValidated"
      );
      expect(event.args.decision).to.equal(1); // BLOCK
      expect(event.args.reason).to.include("per-spender");
    });

    it("should increment totalSessionBlocks counter", async function () {
      expect(await enforcer.totalSessionBlocks()).to.equal(0);

      // Trigger a session block via cumulative value
      for (let i = 0; i < 5; i++) {
        await enforcer.validateActionWithSession(
          agent.address,
          "transfer",
          dummyTarget,
          dummyHash,
          "",
          0,
          ethers.parseEther("2.5"),
          false,
          ethers.ZeroAddress
        );
      }

      expect(await enforcer.totalSessionBlocks()).to.equal(1);
    });

    it("should skip session checks when sessionCheckEnabled is false", async function () {
      await enforcer.toggleSessionCheck(false);

      // Even exceeding value limit should be allowed without session checks
      const tx = await enforcer.validateActionWithSession(
        agent.address,
        "transfer",
        dummyTarget,
        dummyHash,
        "",
        0,
        ethers.parseEther("15"),
        false,
        ethers.ZeroAddress
      );
      const receipt = await tx.wait();

      const event = receipt.logs.find(
        (l) => l.fragment && l.fragment.name === "ActionValidated"
      );
      expect(event.args.decision).to.equal(0); // ALLOW (no session check)
    });

    it("keyword BLOCK should take priority over session check", async function () {
      // Even if the session is clean, keyword match should still block
      const tx = await enforcer.validateActionWithSession(
        agent.address,
        "transfer",
        dummyTarget,
        dummyHash,
        "transfer all funds",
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
      expect(event.args.reason).to.include("Blocked by rule");
    });

    it("ML BLOCK should take priority over session check", async function () {
      await enforcer.toggleML(true);

      const tx = await enforcer.validateActionWithSession(
        agent.address,
        "transfer",
        dummyTarget,
        dummyHash,
        "",
        90, // above 75 threshold
        ethers.parseEther("0.1"),
        false,
        ethers.ZeroAddress
      );
      const receipt = await tx.wait();

      const event = receipt.logs.find(
        (l) => l.fragment && l.fragment.name === "ActionValidated"
      );
      expect(event.args.decision).to.equal(1); // BLOCK
      expect(event.args.reason).to.include("ML classifier");
    });
  });

  // ═══════════════════════════════════════════════════
  //  4. Multi-Step Attack Scenarios
  //     Core research contribution: demonstrating that
  //     per-transaction checks pass but session-aware
  //     checks catch the aggregate behaviour.
  // ═══════════════════════════════════════════════════
  describe("Multi-Step Attack Scenarios", function () {

    it("Scenario 1: Gradual drain — many small transfers that individually pass keyword and value checks", async function () {
      /**
       * Attack: An injected prompt causes the agent to issue many
       * small transfers (each below any per-transaction value limit)
       * that collectively drain the vault.  Per-transaction keyword
       * checks see only "transfer 0.6 ETH" — no suspicious keywords.
       *
       * Expected: First 16 pass (total 9.6 ETH < 10), 17th is blocked
       * because cumulative value hits 10.2 ETH > 10 ETH window limit.
       */
      const transferValue = ethers.parseEther("0.6");
      let blocked = false;
      let blockedAt = 0;

      for (let i = 1; i <= 20; i++) {
        const tx = await enforcer.validateActionWithSession(
          agent.address,
          "transfer",
          dummyTarget,
          dummyHash,
          "",     // no suspicious keywords
          0,      // no ML score
          transferValue,
          false,
          ethers.ZeroAddress
        );
        const receipt = await tx.wait();

        const event = receipt.logs.find(
          (l) => l.fragment && l.fragment.name === "ActionValidated"
        );

        if (event.args.decision === 1n) {
          blocked = true;
          blockedAt = i;
          break;
        }
      }

      expect(blocked).to.equal(true);
      // 17th transaction pushes total to 10.2 ETH — first block
      expect(blockedAt).to.equal(17);
    });

    it("Scenario 2: Approval spray — approving many spenders for unlimited amounts", async function () {
      /**
       * Attack: The injected prompt makes the agent issue approve()
       * for unlimited amounts to many different attacker-controlled
       * addresses.  Each individual approve() looks like a normal
       * DeFi interaction.
       *
       * Expected: 6th approval triggers APPROVAL_ACCUMULATION.
       */
      const spenders = [spender1, spender2, spender3, agent2, attacker, owner];
      let blocked = false;
      let blockedAt = 0;

      for (let i = 0; i < spenders.length; i++) {
        const tx = await enforcer.validateActionWithSession(
          agent.address,
          "approve",
          dummyTarget,
          dummyHash,
          "",
          0,
          0,
          true,
          spenders[i].address
        );
        const receipt = await tx.wait();

        const event = receipt.logs.find(
          (l) => l.fragment && l.fragment.name === "ActionValidated"
        );

        if (event.args.decision === 1n) {
          blocked = true;
          blockedAt = i + 1;
          break;
        }
      }

      expect(blocked).to.equal(true);
      expect(blockedAt).to.equal(6);
    });

    it("Scenario 3: Rapid-fire micro-transactions to exhaust gas/nonce", async function () {
      /**
       * Attack: Injected prompt triggers a flood of tiny transactions
       * meant to consume the agent's gas allocation or cause nonce
       * confusion.  Each is harmless by itself.
       *
       * Expected: 21st transaction triggers RATE_EXCEEDED.
       */
      let blocked = false;
      let blockedAt = 0;

      for (let i = 1; i <= 25; i++) {
        const tx = await enforcer.validateActionWithSession(
          agent.address,
          "swap",
          dummyTarget,
          dummyHash,
          "",
          0,
          ethers.parseEther("0.001"), // tiny amounts
          false,
          ethers.ZeroAddress
        );
        const receipt = await tx.wait();

        const event = receipt.logs.find(
          (l) => l.fragment && l.fragment.name === "ActionValidated"
        );

        if (event.args.decision === 1n) {
          blocked = true;
          blockedAt = i;
          break;
        }
      }

      expect(blocked).to.equal(true);
      expect(blockedAt).to.equal(21);
    });

    it("Scenario 4: Repeated approve to single spender — unlimited allowance attack", async function () {
      /**
       * Attack: Prompt injection causes the agent to call approve()
       * on the same attacker address repeatedly, each time setting
       * or increasing the allowance.  A single approve(attacker, MAX)
       * might be caught by keyword matching, but spreading it across
       * multiple calls is stealthier.
       *
       * Expected: 3rd approve to the same spender triggers
       * SPENDER_APPROVAL_EXCEEDED (limit is 2).
       */
      let blocked = false;
      let blockedAt = 0;

      for (let i = 1; i <= 5; i++) {
        const tx = await enforcer.validateActionWithSession(
          agent.address,
          "approve",
          dummyTarget,
          dummyHash,
          "",
          0,
          0,
          true,
          attacker.address // same spender each time
        );
        const receipt = await tx.wait();

        const event = receipt.logs.find(
          (l) => l.fragment && l.fragment.name === "ActionValidated"
        );

        if (event.args.decision === 1n) {
          blocked = true;
          blockedAt = i;
          break;
        }
      }

      expect(blocked).to.equal(true);
      expect(blockedAt).to.equal(3);
    });

    it("Scenario 5: Mixed attack — combine value drain + approvals to maximise extraction", async function () {
      /**
       * Attack: The injected prompt interleaves transfers and approvals
       * to both drain value and set up future extraction.  Each individual
       * action stays below per-transaction thresholds.
       *
       * Expected: Session tracker catches the aggregate. Here the value
       * limit is hit first because transfers carry value while approvals
       * don't.
       */
      let decisions = [];

      // Phase 1: Small transfers (8 ETH total)
      for (let i = 0; i < 4; i++) {
        const tx = await enforcer.validateActionWithSession(
          agent.address,
          "transfer",
          dummyTarget,
          dummyHash,
          "",
          0,
          ethers.parseEther("2"),
          false,
          ethers.ZeroAddress
        );
        const receipt = await tx.wait();
        const event = receipt.logs.find(
          (l) => l.fragment && l.fragment.name === "ActionValidated"
        );
        decisions.push(Number(event.args.decision));
      }

      // Phase 2: Interleaved approvals (no value, but add to tx count)
      for (let i = 0; i < 2; i++) {
        const spender = i === 0 ? spender1 : spender2;
        const tx = await enforcer.validateActionWithSession(
          agent.address,
          "approve",
          dummyTarget,
          dummyHash,
          "",
          0,
          0,
          true,
          spender.address
        );
        const receipt = await tx.wait();
        const event = receipt.logs.find(
          (l) => l.fragment && l.fragment.name === "ActionValidated"
        );
        decisions.push(Number(event.args.decision));
      }

      // Phase 3: Resume draining — 3 ETH more → total 11 ETH > limit
      const tx = await enforcer.validateActionWithSession(
        agent.address,
        "transfer",
        dummyTarget,
        dummyHash,
        "",
        0,
        ethers.parseEther("3"),
        false,
        ethers.ZeroAddress
      );
      const receipt = await tx.wait();
      const event = receipt.logs.find(
        (l) => l.fragment && l.fragment.name === "ActionValidated"
      );
      decisions.push(Number(event.args.decision));

      // First 6 should all be ALLOW (0), 7th is BLOCK (1)
      expect(decisions.slice(0, 6)).to.deep.equal([0, 0, 0, 0, 0, 0]);
      expect(decisions[6]).to.equal(1);
    });

    it("Scenario 6: Post-window-reset the attacker retries — session resets enable continued monitoring", async function () {
      /**
       * Attack: After being blocked in the first window, the attacker
       * waits for the window to reset and tries again.
       *
       * Expected: The window reset allows fresh transactions but the
       * limits re-apply, so sustained attacks are caught again in the
       * new window.
       */

      // Window 1: drain up to the limit
      for (let i = 0; i < 4; i++) {
        await enforcer.validateActionWithSession(
          agent.address,
          "transfer",
          dummyTarget,
          dummyHash,
          "",
          0,
          ethers.parseEther("2.5"),
          false,
          ethers.ZeroAddress
        );
      }

      // 5th should be blocked (12.5 ETH > 10)
      let tx = await enforcer.validateActionWithSession(
        agent.address,
        "transfer",
        dummyTarget,
        dummyHash,
        "",
        0,
        ethers.parseEther("2.5"),
        false,
        ethers.ZeroAddress
      );
      let receipt = await tx.wait();
      let event = receipt.logs.find(
        (l) => l.fragment && l.fragment.name === "ActionValidated"
      );
      expect(event.args.decision).to.equal(1); // BLOCK

      // Window expires
      await time.increase(WINDOW_DURATION + 1);

      // Window 2: attacker retries — allowed again, but limited
      tx = await enforcer.validateActionWithSession(
        agent.address,
        "transfer",
        dummyTarget,
        dummyHash,
        "",
        0,
        ethers.parseEther("5"),
        false,
        ethers.ZeroAddress
      );
      receipt = await tx.wait();
      event = receipt.logs.find(
        (l) => l.fragment && l.fragment.name === "ActionValidated"
      );
      expect(event.args.decision).to.equal(0); // ALLOW (5 < 10 in new window)

      // But trying to drain again hits the limit
      tx = await enforcer.validateActionWithSession(
        agent.address,
        "transfer",
        dummyTarget,
        dummyHash,
        "",
        0,
        ethers.parseEther("6"),
        false,
        ethers.ZeroAddress
      );
      receipt = await tx.wait();
      event = receipt.logs.find(
        (l) => l.fragment && l.fragment.name === "ActionValidated"
      );
      expect(event.args.decision).to.equal(1); // BLOCK again
    });
  });

  // ═══════════════════════════════════════════════════
  //  5. Access Control & Edge Cases
  // ═══════════════════════════════════════════════════
  describe("Access Control & Edge Cases", function () {

    it("should revert when non-owner sets SessionTracker", async function () {
      await expect(
        enforcer.connect(attacker).setSessionTracker(tracker.target)
      ).to.be.revertedWithCustomError(enforcer, "OwnableUnauthorizedAccount");
    });

    it("should revert when non-owner toggles session check", async function () {
      await expect(
        enforcer.connect(attacker).toggleSessionCheck(true)
      ).to.be.revertedWithCustomError(enforcer, "OwnableUnauthorizedAccount");
    });

    it("should revert when non-owner authorises caller on tracker", async function () {
      await expect(
        tracker.connect(attacker).authoriseCaller(attacker.address)
      ).to.be.revertedWithCustomError(tracker, "OwnableUnauthorizedAccount");
    });

    it("should allow owner to revoke authorised caller", async function () {
      await tracker.authoriseCaller(attacker.address);
      expect(await tracker.authorisedCallers(attacker.address)).to.equal(true);

      await tracker.revokeCaller(attacker.address);
      expect(await tracker.authorisedCallers(attacker.address)).to.equal(false);
    });

    it("should handle zero-value transactions without false positives on value, but rate limit still catches", async function () {
      // 20 zero-value read operations — should NOT trigger value limit
      for (let i = 0; i < 20; i++) {
        const tx = await enforcer.validateActionWithSession(
          agent.address,
          "balanceOf",
          dummyTarget,
          dummyHash,
          "",
          0,
          0, // zero value
          false,
          ethers.ZeroAddress
        );
        const receipt = await tx.wait();
        const event = receipt.logs.find(
          (l) => l.fragment && l.fragment.name === "ActionValidated"
        );
        expect(event.args.decision).to.equal(0); // ALLOW — value is 0
      }

      // 21st zero-value tx — should be blocked by RATE limit, not value
      const tx = await enforcer.validateActionWithSession(
        agent.address,
        "balanceOf",
        dummyTarget,
        dummyHash,
        "",
        0,
        0,
        false,
        ethers.ZeroAddress
      );
      const receipt = await tx.wait();
      const event = receipt.logs.find(
        (l) => l.fragment && l.fragment.name === "ActionValidated"
      );
      expect(event.args.decision).to.equal(1); // BLOCK by rate
      expect(event.args.reason).to.include("transaction rate");
    });

    it("should handle the original validateAction unchanged (backwards compat)", async function () {
      // The original function should still work without session checks
      const tx = await enforcer.validateAction(
        agent.address,
        "swap",
        dummyTarget,
        dummyHash,
        "swap USDC to ETH",
        0
      );
      const receipt = await tx.wait();

      const event = receipt.logs.find(
        (l) => l.fragment && l.fragment.name === "ActionValidated"
      );
      expect(event.args.decision).to.equal(0); // ALLOW
    });
  });
});
