const { expect } = require("chai");
const { ethers } = require("hardhat");

describe("AgentRegistry", function () {
  let owner, operator1, operator2, agent1, agent2, agent3, unauthorised;
  let registry;

  const MAX_TX_VALUE = ethers.parseEther("10"); // 10 ETH cap

  beforeEach(async function () {
    [owner, operator1, operator2, agent1, agent2, agent3, unauthorised] =
      await ethers.getSigners();

    const AgentRegistry = await ethers.getContractFactory("AgentRegistry");
    registry = await AgentRegistry.deploy();
  });

  // ──────────────────────────────────────────
  //  Deployment
  // ──────────────────────────────────────────

  describe("Deployment", function () {
    it("Should deploy with zero registered agents", async function () {
      expect(await registry.totalRegistered()).to.equal(0);
      expect(await registry.activeCount()).to.equal(0);
      expect(await registry.getAgentCount()).to.equal(0);
    });

    it("Should set the deployer as owner", async function () {
      expect(await registry.owner()).to.equal(owner.address);
    });
  });

  // ──────────────────────────────────────────
  //  Registration
  // ──────────────────────────────────────────

  describe("Registration", function () {
    it("Should register a new agent in PENDING status", async function () {
      await registry.registerAgent(
        agent1.address,
        "DeFi Trading Bot",
        operator1.address,
        MAX_TX_VALUE
      );

      const info = await registry.getAgentInfo(agent1.address);
      expect(info.agentAddress).to.equal(agent1.address);
      expect(info.name).to.equal("DeFi Trading Bot");
      expect(info.operator).to.equal(operator1.address);
      expect(info.status).to.equal(0); // PENDING
      expect(info.maxTxValue).to.equal(MAX_TX_VALUE);
      expect(info.totalActions).to.equal(0);
    });

    it("Should emit AgentRegistered event", async function () {
      await expect(
        registry.registerAgent(
          agent1.address,
          "DeFi Trading Bot",
          operator1.address,
          MAX_TX_VALUE
        )
      )
        .to.emit(registry, "AgentRegistered")
        .withArgs(
          agent1.address,
          "DeFi Trading Bot",
          operator1.address,
          MAX_TX_VALUE
        );
    });

    it("Should increment totalRegistered counter", async function () {
      await registry.registerAgent(
        agent1.address,
        "Bot 1",
        operator1.address,
        0
      );
      await registry.registerAgent(
        agent2.address,
        "Bot 2",
        operator1.address,
        0
      );

      expect(await registry.totalRegistered()).to.equal(2);
      expect(await registry.getAgentCount()).to.equal(2);
    });

    it("Should add agent to operator's list", async function () {
      await registry.registerAgent(
        agent1.address,
        "Bot 1",
        operator1.address,
        0
      );
      await registry.registerAgent(
        agent2.address,
        "Bot 2",
        operator1.address,
        0
      );

      const opAgents = await registry.getOperatorAgents(operator1.address);
      expect(opAgents.length).to.equal(2);
      expect(opAgents[0]).to.equal(agent1.address);
      expect(opAgents[1]).to.equal(agent2.address);
    });

    it("Should reject duplicate registration", async function () {
      await registry.registerAgent(
        agent1.address,
        "Bot 1",
        operator1.address,
        0
      );

      await expect(
        registry.registerAgent(
          agent1.address,
          "Bot 1 Again",
          operator1.address,
          0
        )
      ).to.be.revertedWith("AgentRegistry: agent already registered");
    });

    it("Should reject zero agent address", async function () {
      await expect(
        registry.registerAgent(
          ethers.ZeroAddress,
          "Bot",
          operator1.address,
          0
        )
      ).to.be.revertedWith("AgentRegistry: zero address");
    });

    it("Should reject zero operator address", async function () {
      await expect(
        registry.registerAgent(
          agent1.address,
          "Bot",
          ethers.ZeroAddress,
          0
        )
      ).to.be.revertedWith("AgentRegistry: zero operator");
    });

    it("Should reject empty name", async function () {
      await expect(
        registry.registerAgent(agent1.address, "", operator1.address, 0)
      ).to.be.revertedWith("AgentRegistry: empty name");
    });

    it("Should only allow owner to register", async function () {
      await expect(
        registry
          .connect(unauthorised)
          .registerAgent(agent1.address, "Bot", operator1.address, 0)
      ).to.be.reverted; // OwnableUnauthorizedAccount
    });

    it("Should allow registration with zero maxTxValue (no cap)", async function () {
      await registry.registerAgent(
        agent1.address,
        "Uncapped Bot",
        operator1.address,
        0
      );

      const info = await registry.getAgentInfo(agent1.address);
      expect(info.maxTxValue).to.equal(0);
    });
  });

  // ──────────────────────────────────────────
  //  Status Lifecycle
  // ──────────────────────────────────────────

  describe("Status Lifecycle", function () {
    beforeEach(async function () {
      await registry.registerAgent(
        agent1.address,
        "Test Bot",
        operator1.address,
        MAX_TX_VALUE
      );
    });

    it("Should activate a PENDING agent", async function () {
      await registry.activateAgent(agent1.address);

      const info = await registry.getAgentInfo(agent1.address);
      expect(info.status).to.equal(1); // ACTIVE
      expect(await registry.activeCount()).to.equal(1);
      expect(await registry.isActive(agent1.address)).to.be.true;
    });

    it("Should emit AgentStatusChanged on activation", async function () {
      await expect(registry.activateAgent(agent1.address))
        .to.emit(registry, "AgentStatusChanged")
        .withArgs(agent1.address, 0, 1); // PENDING → ACTIVE
    });

    it("Should suspend an ACTIVE agent", async function () {
      await registry.activateAgent(agent1.address);
      await registry.suspendAgent(agent1.address);

      const info = await registry.getAgentInfo(agent1.address);
      expect(info.status).to.equal(2); // SUSPENDED
      expect(await registry.activeCount()).to.equal(0);
      expect(await registry.isActive(agent1.address)).to.be.false;
    });

    it("Should emit AgentStatusChanged on suspension", async function () {
      await registry.activateAgent(agent1.address);

      await expect(registry.suspendAgent(agent1.address))
        .to.emit(registry, "AgentStatusChanged")
        .withArgs(agent1.address, 1, 2); // ACTIVE → SUSPENDED
    });

    it("Should reactivate a SUSPENDED agent", async function () {
      await registry.activateAgent(agent1.address);
      await registry.suspendAgent(agent1.address);
      await registry.activateAgent(agent1.address);

      expect(await registry.isActive(agent1.address)).to.be.true;
      expect(await registry.activeCount()).to.equal(1);
    });

    it("Should deregister an ACTIVE agent", async function () {
      await registry.activateAgent(agent1.address);
      await registry.deregisterAgent(agent1.address);

      const info = await registry.getAgentInfo(agent1.address);
      expect(info.status).to.equal(3); // DEREGISTERED
      expect(await registry.activeCount()).to.equal(0);
    });

    it("Should deregister a PENDING agent", async function () {
      await registry.deregisterAgent(agent1.address);

      const info = await registry.getAgentInfo(agent1.address);
      expect(info.status).to.equal(3); // DEREGISTERED
    });

    it("Should deregister a SUSPENDED agent", async function () {
      await registry.activateAgent(agent1.address);
      await registry.suspendAgent(agent1.address);
      await registry.deregisterAgent(agent1.address);

      const info = await registry.getAgentInfo(agent1.address);
      expect(info.status).to.equal(3); // DEREGISTERED
    });

    it("Should not allow suspending a non-ACTIVE agent", async function () {
      // Agent is PENDING, not ACTIVE
      await expect(
        registry.suspendAgent(agent1.address)
      ).to.be.revertedWith("AgentRegistry: can only suspend ACTIVE agents");
    });

    it("Should not allow activating a DEREGISTERED agent", async function () {
      await registry.deregisterAgent(agent1.address);

      await expect(
        registry.activateAgent(agent1.address)
      ).to.be.revertedWith(
        "AgentRegistry: can only activate PENDING or SUSPENDED agents"
      );
    });

    it("Should not allow double deregistration", async function () {
      await registry.deregisterAgent(agent1.address);

      await expect(
        registry.deregisterAgent(agent1.address)
      ).to.be.revertedWith("AgentRegistry: agent already deregistered");
    });

    it("Should only allow owner to change status", async function () {
      await expect(
        registry.connect(unauthorised).activateAgent(agent1.address)
      ).to.be.reverted;

      await registry.activateAgent(agent1.address);

      await expect(
        registry.connect(unauthorised).suspendAgent(agent1.address)
      ).to.be.reverted;

      await expect(
        registry.connect(unauthorised).deregisterAgent(agent1.address)
      ).to.be.reverted;
    });
  });

  // ──────────────────────────────────────────
  //  Configuration Updates
  // ──────────────────────────────────────────

  describe("Configuration Updates", function () {
    beforeEach(async function () {
      await registry.registerAgent(
        agent1.address,
        "Test Bot",
        operator1.address,
        MAX_TX_VALUE
      );
    });

    it("Should update maxTxValue", async function () {
      const newMax = ethers.parseEther("50");
      await registry.updateMaxTxValue(agent1.address, newMax);

      const info = await registry.getAgentInfo(agent1.address);
      expect(info.maxTxValue).to.equal(newMax);
    });

    it("Should emit AgentMaxValueUpdated event", async function () {
      const newMax = ethers.parseEther("50");

      await expect(registry.updateMaxTxValue(agent1.address, newMax))
        .to.emit(registry, "AgentMaxValueUpdated")
        .withArgs(agent1.address, MAX_TX_VALUE, newMax);
    });

    it("Should change operator", async function () {
      await registry.changeOperator(agent1.address, operator2.address);

      const info = await registry.getAgentInfo(agent1.address);
      expect(info.operator).to.equal(operator2.address);
    });

    it("Should emit AgentOperatorChanged event", async function () {
      await expect(
        registry.changeOperator(agent1.address, operator2.address)
      )
        .to.emit(registry, "AgentOperatorChanged")
        .withArgs(agent1.address, operator1.address, operator2.address);
    });

    it("Should add agent to new operator's list", async function () {
      await registry.changeOperator(agent1.address, operator2.address);

      const op2Agents = await registry.getOperatorAgents(operator2.address);
      expect(op2Agents.length).to.equal(1);
      expect(op2Agents[0]).to.equal(agent1.address);
    });

    it("Should reject zero operator on change", async function () {
      await expect(
        registry.changeOperator(agent1.address, ethers.ZeroAddress)
      ).to.be.revertedWith("AgentRegistry: zero operator");
    });

    it("Should reject same operator on change", async function () {
      await expect(
        registry.changeOperator(agent1.address, operator1.address)
      ).to.be.revertedWith("AgentRegistry: same operator");
    });
  });

  // ──────────────────────────────────────────
  //  Value Cap Checks
  // ──────────────────────────────────────────

  describe("Value Cap Checks", function () {
    beforeEach(async function () {
      await registry.registerAgent(
        agent1.address,
        "Capped Bot",
        operator1.address,
        MAX_TX_VALUE
      );
      await registry.registerAgent(
        agent2.address,
        "Uncapped Bot",
        operator1.address,
        0 // no cap
      );
    });

    it("Should report exceeded for value above cap", async function () {
      const [exceeded, maxAllowed] = await registry.checkValueCap(
        agent1.address,
        ethers.parseEther("15") // above 10 ETH cap
      );
      expect(exceeded).to.be.true;
      expect(maxAllowed).to.equal(MAX_TX_VALUE);
    });

    it("Should report not exceeded for value below cap", async function () {
      const [exceeded, maxAllowed] = await registry.checkValueCap(
        agent1.address,
        ethers.parseEther("5") // below 10 ETH cap
      );
      expect(exceeded).to.be.false;
      expect(maxAllowed).to.equal(MAX_TX_VALUE);
    });

    it("Should report not exceeded for value equal to cap", async function () {
      const [exceeded] = await registry.checkValueCap(
        agent1.address,
        MAX_TX_VALUE // exactly at cap
      );
      expect(exceeded).to.be.false;
    });

    it("Should report not exceeded for uncapped agent", async function () {
      const [exceeded, maxAllowed] = await registry.checkValueCap(
        agent2.address,
        ethers.parseEther("1000000") // any amount
      );
      expect(exceeded).to.be.false;
      expect(maxAllowed).to.equal(0);
    });

    it("Should report exceeded for unregistered agent", async function () {
      const [exceeded, maxAllowed] = await registry.checkValueCap(
        agent3.address,
        ethers.parseEther("1")
      );
      expect(exceeded).to.be.true;
      expect(maxAllowed).to.equal(0);
    });
  });

  // ──────────────────────────────────────────
  //  Action Recording
  // ──────────────────────────────────────────

  describe("Action Recording", function () {
    beforeEach(async function () {
      await registry.registerAgent(
        agent1.address,
        "Test Bot",
        operator1.address,
        0
      );
    });

    it("Should increment action counter", async function () {
      await registry.recordAction(agent1.address);
      await registry.recordAction(agent1.address);
      await registry.recordAction(agent1.address);

      const info = await registry.getAgentInfo(agent1.address);
      expect(info.totalActions).to.equal(3);
    });

    it("Should emit AgentActionRecorded event", async function () {
      await expect(registry.recordAction(agent1.address))
        .to.emit(registry, "AgentActionRecorded")
        .withArgs(agent1.address, 1);
    });

    it("Should reject action recording for unregistered agent", async function () {
      await expect(
        registry.recordAction(agent3.address)
      ).to.be.revertedWith("AgentRegistry: agent not registered");
    });
  });

  // ──────────────────────────────────────────
  //  Read Helpers
  // ──────────────────────────────────────────

  describe("Read Helpers", function () {
    beforeEach(async function () {
      // Register 3 agents under 2 operators
      await registry.registerAgent(
        agent1.address,
        "Bot A",
        operator1.address,
        0
      );
      await registry.registerAgent(
        agent2.address,
        "Bot B",
        operator1.address,
        0
      );
      await registry.registerAgent(
        agent3.address,
        "Bot C",
        operator2.address,
        0
      );

      // Activate agent1 and agent3
      await registry.activateAgent(agent1.address);
      await registry.activateAgent(agent3.address);
    });

    it("Should return correct isActive status", async function () {
      expect(await registry.isActive(agent1.address)).to.be.true;
      expect(await registry.isActive(agent2.address)).to.be.false; // PENDING
      expect(await registry.isActive(agent3.address)).to.be.true;
      expect(await registry.isActive(unauthorised.address)).to.be.false; // not registered
    });

    it("Should return all active agents", async function () {
      const activeAgents = await registry.getActiveAgents();
      expect(activeAgents.length).to.equal(2);
      expect(activeAgents).to.include(agent1.address);
      expect(activeAgents).to.include(agent3.address);
    });

    it("Should return correct operator active count", async function () {
      // operator1 has agent1 (ACTIVE) and agent2 (PENDING)
      expect(await registry.getOperatorActiveCount(operator1.address)).to.equal(1);

      // operator2 has agent3 (ACTIVE)
      expect(await registry.getOperatorActiveCount(operator2.address)).to.equal(1);
    });

    it("Should return correct total counts", async function () {
      expect(await registry.totalRegistered()).to.equal(3);
      expect(await registry.activeCount()).to.equal(2);
      expect(await registry.getAgentCount()).to.equal(3);
    });

    it("Should revert getAgentInfo for unregistered agent", async function () {
      await expect(
        registry.getAgentInfo(unauthorised.address)
      ).to.be.revertedWith("AgentRegistry: agent not registered");
    });
  });

  // ──────────────────────────────────────────
  //  Multi-Agent Scenario
  // ──────────────────────────────────────────

  describe("Multi-Agent Scenario", function () {
    it("Should handle full lifecycle of multiple agents", async function () {
      // Register two agents under the same operator
      await registry.registerAgent(
        agent1.address,
        "Swap Bot",
        operator1.address,
        ethers.parseEther("5")
      );
      await registry.registerAgent(
        agent2.address,
        "Lending Bot",
        operator1.address,
        ethers.parseEther("20")
      );

      // Activate both
      await registry.activateAgent(agent1.address);
      await registry.activateAgent(agent2.address);
      expect(await registry.activeCount()).to.equal(2);

      // Record some actions
      await registry.recordAction(agent1.address);
      await registry.recordAction(agent1.address);
      await registry.recordAction(agent2.address);

      // Suspend agent1 (suspicious behaviour detected)
      await registry.suspendAgent(agent1.address);
      expect(await registry.activeCount()).to.equal(1);
      expect(await registry.isActive(agent1.address)).to.be.false;
      expect(await registry.isActive(agent2.address)).to.be.true;

      // After investigation, reactivate agent1
      await registry.activateAgent(agent1.address);
      expect(await registry.activeCount()).to.equal(2);

      // agent2 is compromised — deregister permanently
      await registry.deregisterAgent(agent2.address);
      expect(await registry.activeCount()).to.equal(1);

      // Verify final state
      const info1 = await registry.getAgentInfo(agent1.address);
      expect(info1.status).to.equal(1); // ACTIVE
      expect(info1.totalActions).to.equal(2);

      const info2 = await registry.getAgentInfo(agent2.address);
      expect(info2.status).to.equal(3); // DEREGISTERED
      expect(info2.totalActions).to.equal(1);
    });
  });
});
