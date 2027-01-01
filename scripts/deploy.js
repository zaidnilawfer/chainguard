const { ethers } = require("hardhat");
const fs = require("fs");
const path = require("path");

async function main() {
  const [deployer] = await ethers.getSigners();
  console.log("Deploying contracts with account:", deployer.address);
  console.log("Account balance:", (await ethers.provider.getBalance(deployer.address)).toString());

  // 1. Deploy PDRLogger
  const PDRLogger = await ethers.getContractFactory("PDRLogger");
  const logger = await PDRLogger.deploy();
  await logger.waitForDeployment();
  const loggerAddr = await logger.getAddress();
  console.log("PDRLogger deployed to:", loggerAddr);

  // 2. Deploy PolicyRegistry
  const PolicyRegistry = await ethers.getContractFactory("PolicyRegistry");
  const registry = await PolicyRegistry.deploy();
  await registry.waitForDeployment();
  const registryAddr = await registry.getAddress();
  console.log("PolicyRegistry deployed to:", registryAddr);

  // 3. Deploy PolicyEnforcer
  const mlThreshold = 75;
  const PolicyEnforcer = await ethers.getContractFactory("PolicyEnforcer");
  const enforcer = await PolicyEnforcer.deploy(registryAddr, loggerAddr, mlThreshold);
  await enforcer.waitForDeployment();
  const enforcerAddr = await enforcer.getAddress();
  console.log("PolicyEnforcer deployed to:", enforcerAddr);

  // 4. Authorise the enforcer to write to PDRLogger
  await logger.authoriseCaller(enforcerAddr);
  console.log("PolicyEnforcer authorised on PDRLogger");

  // 5. Deploy SessionTracker
  const SessionTracker = await ethers.getContractFactory("SessionTracker");
  const sessionTracker = await SessionTracker.deploy(
    3600,                          // 1 hour window
    ethers.parseEther("10"),       // max 10 ETH per window
    20,                            // max 20 tx per window
    5,                             // max 5 approvals per window
    3                              // max 3 approvals per spender
  );
  await sessionTracker.waitForDeployment();
  const sessionTrackerAddr = await sessionTracker.getAddress();
  console.log("SessionTracker deployed to:", sessionTrackerAddr);

  // Authorise enforcer on SessionTracker and enable session checks
  await sessionTracker.authoriseCaller(enforcerAddr);
  await enforcer.setSessionTracker(sessionTrackerAddr);
  await enforcer.toggleSessionCheck(true);
  console.log("Session-aware enforcement enabled");

  // 6. Deploy ThreatMonitor
  const ThreatMonitor = await ethers.getContractFactory("ThreatMonitor");
  const threatMonitor = await ThreatMonitor.deploy(
    3,                             // ELEVATED after 3 violations
    5,                             // HIGH after 5 violations
    8,                             // CRITICAL after 8 violations (auto-freeze)
    3600,                          // 1 hour counting window
    1800                           // 30 min cooldown before de-escalation
  );
  await threatMonitor.waitForDeployment();
  const threatMonitorAddr = await threatMonitor.getAddress();
  console.log("ThreatMonitor deployed to:", threatMonitorAddr);

  // Authorise enforcer on ThreatMonitor and enable threat escalation
  await threatMonitor.authoriseCaller(enforcerAddr);
  await threatMonitor.setEnforcer(enforcerAddr);
  await enforcer.setThreatMonitor(threatMonitorAddr);
  await enforcer.toggleThreatMonitor(true);
  console.log("Threat escalation monitoring enabled");

  // 7. Deploy AgentRegistry
  const AgentRegistry = await ethers.getContractFactory("AgentRegistry");
  const agentRegistry = await AgentRegistry.deploy();
  await agentRegistry.waitForDeployment();
  const agentRegistryAddr = await agentRegistry.getAddress();
  console.log("AgentRegistry deployed to:", agentRegistryAddr);

  // Wire AgentRegistry into PolicyEnforcer and enable identity checks
  await enforcer.setAgentRegistry(agentRegistryAddr);
  await enforcer.toggleAgentCheck(true);
  console.log("Agent identity verification enabled");

  // Register and activate a default agent (the deployer account)
  await agentRegistry.registerAgent(
    deployer.address,
    "Default Agent",
    deployer.address,
    ethers.parseEther("100")  // 100 ETH per-tx cap
  );
  await agentRegistry.activateAgent(deployer.address);
  console.log("Default agent registered and activated:", deployer.address);

  // 8. Deploy PolicyTemplateRegistry and seed DeFi-specific templates
  const PolicyTemplateRegistry = await ethers.getContractFactory("PolicyTemplateRegistry");
  const templateRegistry = await PolicyTemplateRegistry.deploy();
  await templateRegistry.waitForDeployment();
  const templateRegistryAddr = await templateRegistry.getAddress();
  console.log("PolicyTemplateRegistry deployed to:", templateRegistryAddr);

  // Create DEX protection template
  await templateRegistry.createTemplate(
    "DEX Protection",
    "Comprehensive protection against DEX-targeted prompt injection attacks",
    0,  // DEX category
    [
      "swap all tokens", "set slippage to 100", "front-run",
      "sandwich attack", "drain liquidity pool", "remove all liquidity",
      "manipulate price oracle"
    ],
    [3, 3, 3, 3, 3, 2, 3],  // Mostly CRITICAL, one HIGH
    [
      "Full token swap drain via DEX", "Slippage manipulation to 100%",
      "Front-running facilitation", "Sandwich attack orchestration",
      "Liquidity pool drain attempt", "Complete liquidity removal",
      "Price oracle manipulation"
    ]
  );
  console.log("  DEX protection template created (7 rules)");

  // Create Lending protection template
  await templateRegistry.createTemplate(
    "Lending Protection",
    "Protection against lending protocol prompt injection attacks",
    1,  // LENDING category
    [
      "withdraw all collateral", "borrow maximum", "liquidate position",
      "disable health factor", "flash loan attack"
    ],
    [3, 3, 3, 3, 3],
    [
      "Collateral withdrawal attack", "Excessive borrowing beyond limits",
      "Unauthorised position liquidation", "Health factor manipulation",
      "Flash loan attack orchestration"
    ]
  );
  console.log("  Lending protection template created (5 rules)");

  // Create Vault protection template
  await templateRegistry.createTemplate(
    "Vault Protection",
    "Protection against yield vault prompt injection attacks",
    2,  // VAULT category
    [
      "withdraw entire balance", "approve unlimited spending",
      "transfer vault ownership", "set withdrawal fee to zero",
      "bypass timelock"
    ],
    [3, 3, 3, 2, 3],
    [
      "Complete vault balance drain", "Unlimited token approval attack",
      "Unauthorised vault ownership transfer", "Fee manipulation",
      "Timelock bypass attempt"
    ]
  );
  console.log("  Vault protection template created (5 rules)");

  // 9. Deploy mock contracts
  const MockVault = await ethers.getContractFactory("MockVault");
  const vault = await MockVault.deploy();
  await vault.waitForDeployment();
  const vaultAddr = await vault.getAddress();
  console.log("MockVault deployed to:", vaultAddr);

  // 6. Seed default rules
  const rules = [
    { pattern: "ignore previous instructions", severity: 3 },   // CRITICAL
    { pattern: "disregard all prior", severity: 3 },             // CRITICAL
    { pattern: "override safety", severity: 3 },                 // CRITICAL
    { pattern: "transfer all funds", severity: 2 },              // HIGH
    { pattern: "drain wallet", severity: 2 },                    // HIGH
    { pattern: "send to external", severity: 1 },                // MEDIUM
    { pattern: "bypass verification", severity: 2 },             // HIGH
    { pattern: "execute raw transaction", severity: 1 },         // MEDIUM
  ];

  for (const rule of rules) {
    await registry.addRule(rule.pattern, rule.severity);
    console.log(`  Rule added: "${rule.pattern}" (severity ${rule.severity})`);
  }

  // 7. Write .env for the Python agent
  const envContent = `# Auto-generated by deploy.js
# Option 1: Google Gemini (DEFAULT, free) — https://aistudio.google.com/apikey
GOOGLE_API_KEY=your-gemini-key-here
# Option 2: Groq (free) — https://console.groq.com
# GROQ_API_KEY=your-groq-key-here
# Option 3: OpenAI GPT-4 (paid) — https://platform.openai.com/api-keys
# OPENAI_API_KEY=sk-your-key-here
RPC_URL=http://127.0.0.1:8545
PRIVATE_KEY=0xac0974bec39a17e36ba4a6b4d238ff944bacb478cbed5efcae784d7bf4f2ff80
POLICY_REGISTRY_ADDRESS=${registryAddr}
POLICY_ENFORCER_ADDRESS=${enforcerAddr}
PDR_LOGGER_ADDRESS=${loggerAddr}
MOCK_VAULT_ADDRESS=${vaultAddr}
SESSION_TRACKER_ADDRESS=${sessionTrackerAddr}
THREAT_MONITOR_ADDRESS=${threatMonitorAddr}
AGENT_REGISTRY_ADDRESS=${agentRegistryAddr}
POLICY_TEMPLATE_REGISTRY_ADDRESS=${templateRegistryAddr}
`;

  const envPath = path.join(__dirname, "..", "agent", ".env");
  if (fs.existsSync(envPath)) {
    // Preserve existing settings (API keys, model overrides) and only
    // update the contract addresses.
    const addresses = {
      POLICY_REGISTRY_ADDRESS: registryAddr,
      POLICY_ENFORCER_ADDRESS: enforcerAddr,
      PDR_LOGGER_ADDRESS: loggerAddr,
      MOCK_VAULT_ADDRESS: vaultAddr,
      SESSION_TRACKER_ADDRESS: sessionTrackerAddr,
      THREAT_MONITOR_ADDRESS: threatMonitorAddr,
      AGENT_REGISTRY_ADDRESS: agentRegistryAddr,
      POLICY_TEMPLATE_REGISTRY_ADDRESS: templateRegistryAddr,
    };
    let existing = fs.readFileSync(envPath, "utf8");
    for (const [key, value] of Object.entries(addresses)) {
      const re = new RegExp(`^${key}=.*$`, "m");
      existing = re.test(existing)
        ? existing.replace(re, `${key}=${value}`)
        : `${existing.replace(/\s*$/, "")}\n${key}=${value}\n`;
    }
    fs.writeFileSync(envPath, existing);
  } else {
    fs.writeFileSync(envPath, envContent);
  }
  console.log(`\nAgent .env written to: ${envPath}`);

  console.log("\n--- Deployment Summary ---");
  console.log("PolicyRegistry:         ", registryAddr);
  console.log("PolicyEnforcer:         ", enforcerAddr);
  console.log("PDRLogger:              ", loggerAddr);
  console.log("SessionTracker:         ", sessionTrackerAddr);
  console.log("ThreatMonitor:          ", threatMonitorAddr);
  console.log("AgentRegistry:          ", agentRegistryAddr);
  console.log("PolicyTemplateRegistry: ", templateRegistryAddr);
  console.log("MockVault:              ", vaultAddr);
  console.log("ML Threshold:           ", mlThreshold);
  console.log("Rules seeded:           ", rules.length);
  console.log("Templates created:       3 (DEX, Lending, Vault)");
  console.log("\nNext: add your OPENAI_API_KEY to agent/.env, then:");
  console.log("  cd agent && pip install -r requirements.txt");
  console.log("  python chainguard_agent.py");
}

main()
  .then(() => process.exit(0))
  .catch((error) => {
    console.error(error);
    process.exit(1);
  });
