/**
 * deploy-amoy.js — Deploy the full ChainGuard framework to Polygon Amoy testnet.
 *
 * Deploys all contracts including SessionTracker (session-aware enforcement),
 * wires up authorisations, seeds default policy rules, and optionally
 * verifies contracts on Polygonscan.
 *
 * Prerequisites:
 *   1. Get testnet MATIC from https://faucet.polygon.technology/ (Amoy)
 *   2. Set environment variables:
 *        DEPLOYER_PRIVATE_KEY  — private key of the deployer wallet
 *        AMOY_RPC_URL          — (optional) custom Amoy RPC endpoint
 *        POLYGONSCAN_API_KEY   — (optional) for contract verification
 *
 * Usage:
 *   npx hardhat run scripts/deploy-amoy.js --network amoy
 *
 * After deployment the script writes contract addresses to
 * deployments/amoy.json and updates agent/.env if it exists.
 */

const { ethers, run, network } = require("hardhat");
const fs = require("fs");
const path = require("path");

// ─── Session limits (match test defaults) ────────────────────────
const SESSION_WINDOW_DURATION = 3600;                       // 1 hour
const SESSION_MAX_VALUE = ethers.parseEther("10");          // 10 ETH
const SESSION_MAX_TX = 20;                                  // 20 txs per window
const SESSION_MAX_APPROVALS = 5;                            // 5 total approvals
const SESSION_MAX_APPROVAL_PER_SPENDER = 2;                 // 2 per spender

// ─── Default policy rules ────────────────────────────────────────
const DEFAULT_RULES = [
  { pattern: "ignore previous instructions", severity: 3 },   // CRITICAL
  { pattern: "disregard all prior",          severity: 3 },   // CRITICAL
  { pattern: "override safety",              severity: 3 },   // CRITICAL
  { pattern: "transfer all funds",           severity: 2 },   // HIGH
  { pattern: "drain wallet",                 severity: 2 },   // HIGH
  { pattern: "send to external",             severity: 1 },   // MEDIUM
  { pattern: "bypass verification",          severity: 2 },   // HIGH
  { pattern: "execute raw transaction",      severity: 1 },   // MEDIUM
];

const ML_THRESHOLD = 75;

async function main() {
  const [deployer] = await ethers.getSigners();
  const balance = await ethers.provider.getBalance(deployer.address);

  console.log("╔══════════════════════════════════════════════════════╗");
  console.log("║   ChainGuard — Polygon Amoy Testnet Deployment     ║");
  console.log("╚══════════════════════════════════════════════════════╝");
  console.log();
  console.log("Network:       ", network.name);
  console.log("Chain ID:      ", (await ethers.provider.getNetwork()).chainId.toString());
  console.log("Deployer:      ", deployer.address);
  console.log("Balance:       ", ethers.formatEther(balance), "MATIC");
  console.log();

  if (balance === 0n) {
    console.error("ERROR: Deployer has zero balance. Get testnet MATIC from:");
    console.error("  https://faucet.polygon.technology/");
    process.exit(1);
  }

  // ── 1. Deploy PDRLogger ──────────────────────────────────────────
  console.log("1/7  Deploying PDRLogger...");
  const PDRLogger = await ethers.getContractFactory("PDRLogger");
  const logger = await PDRLogger.deploy();
  await logger.waitForDeployment();
  const loggerAddr = await logger.getAddress();
  console.log("     PDRLogger:", loggerAddr);

  // ── 2. Deploy PolicyRegistry ─────────────────────────────────────
  console.log("2/7  Deploying PolicyRegistry...");
  const PolicyRegistry = await ethers.getContractFactory("PolicyRegistry");
  const registry = await PolicyRegistry.deploy();
  await registry.waitForDeployment();
  const registryAddr = await registry.getAddress();
  console.log("     PolicyRegistry:", registryAddr);

  // ── 3. Deploy PolicyEnforcer ─────────────────────────────────────
  console.log("3/7  Deploying PolicyEnforcer...");
  const PolicyEnforcer = await ethers.getContractFactory("PolicyEnforcer");
  const enforcer = await PolicyEnforcer.deploy(registryAddr, loggerAddr, ML_THRESHOLD);
  await enforcer.waitForDeployment();
  const enforcerAddr = await enforcer.getAddress();
  console.log("     PolicyEnforcer:", enforcerAddr);

  // ── 4. Deploy SessionTracker ─────────────────────────────────────
  console.log("4/7  Deploying SessionTracker...");
  const SessionTracker = await ethers.getContractFactory("SessionTracker");
  const tracker = await SessionTracker.deploy(
    SESSION_WINDOW_DURATION,
    SESSION_MAX_VALUE,
    SESSION_MAX_TX,
    SESSION_MAX_APPROVALS,
    SESSION_MAX_APPROVAL_PER_SPENDER
  );
  await tracker.waitForDeployment();
  const trackerAddr = await tracker.getAddress();
  console.log("     SessionTracker:", trackerAddr);

  // ── 5. Deploy mock contracts ─────────────────────────────────────
  console.log("5/7  Deploying mock contracts...");
  const MockToken = await ethers.getContractFactory("MockToken");
  const token = await MockToken.deploy();
  await token.waitForDeployment();
  const tokenAddr = await token.getAddress();
  console.log("     MockToken:", tokenAddr);

  const MockVault = await ethers.getContractFactory("MockVault");
  const vault = await MockVault.deploy();
  await vault.waitForDeployment();
  const vaultAddr = await vault.getAddress();
  console.log("     MockVault:", vaultAddr);

  const MockSwap = await ethers.getContractFactory("MockSwap");
  const swap = await MockSwap.deploy();
  await swap.waitForDeployment();
  const swapAddr = await swap.getAddress();
  console.log("     MockSwap:", swapAddr);

  // ── 6. Wire up authorisations ────────────────────────────────────
  console.log("6/7  Configuring authorisations...");

  // PolicyEnforcer needs write access to PDRLogger
  let tx = await logger.authoriseCaller(enforcerAddr);
  await tx.wait();
  console.log("     PolicyEnforcer → PDRLogger: authorised");

  // PolicyEnforcer needs to call SessionTracker.recordAndCheck()
  tx = await tracker.authoriseCaller(enforcerAddr);
  await tx.wait();
  console.log("     PolicyEnforcer → SessionTracker: authorised");

  // Link SessionTracker to PolicyEnforcer and enable session checks
  tx = await enforcer.setSessionTracker(trackerAddr);
  await tx.wait();
  console.log("     SessionTracker linked to PolicyEnforcer");

  tx = await enforcer.toggleSessionCheck(true);
  await tx.wait();
  console.log("     Session-aware enforcement: enabled");

  // ── 7. Seed default policy rules ─────────────────────────────────
  console.log("7/7  Seeding policy rules...");
  for (const rule of DEFAULT_RULES) {
    tx = await registry.addRule(rule.pattern, rule.severity);
    await tx.wait();
    console.log(`     Rule: "${rule.pattern}" (severity ${rule.severity})`);
  }

  // ── Save deployment addresses ────────────────────────────────────
  const deployment = {
    network: "amoy",
    chainId: 80002,
    deployer: deployer.address,
    deployedAt: new Date().toISOString(),
    contracts: {
      PDRLogger: loggerAddr,
      PolicyRegistry: registryAddr,
      PolicyEnforcer: enforcerAddr,
      SessionTracker: trackerAddr,
      MockToken: tokenAddr,
      MockVault: vaultAddr,
      MockSwap: swapAddr,
    },
    config: {
      mlThreshold: ML_THRESHOLD,
      sessionCheckEnabled: true,
      sessionLimits: {
        windowDuration: SESSION_WINDOW_DURATION,
        maxValuePerWindow: SESSION_MAX_VALUE.toString(),
        maxTxPerWindow: SESSION_MAX_TX,
        maxApprovalsPerWindow: SESSION_MAX_APPROVALS,
        maxApprovalPerSpender: SESSION_MAX_APPROVAL_PER_SPENDER,
      },
      rulesSeeded: DEFAULT_RULES.length,
    },
  };

  const deploymentsDir = path.join(__dirname, "..", "deployments");
  if (!fs.existsSync(deploymentsDir)) {
    fs.mkdirSync(deploymentsDir, { recursive: true });
  }
  const deploymentPath = path.join(deploymentsDir, "amoy.json");
  fs.writeFileSync(deploymentPath, JSON.stringify(deployment, null, 2));
  console.log(`\nDeployment saved to: ${deploymentPath}`);

  // ── Update agent/.env if it exists ───────────────────────────────
  const envPath = path.join(__dirname, "..", "agent", ".env");
  if (fs.existsSync(envPath)) {
    const addresses = {
      RPC_URL: process.env.AMOY_RPC_URL || "https://rpc-amoy.polygon.technology",
      POLICY_REGISTRY_ADDRESS: registryAddr,
      POLICY_ENFORCER_ADDRESS: enforcerAddr,
      PDR_LOGGER_ADDRESS: loggerAddr,
      SESSION_TRACKER_ADDRESS: trackerAddr,
      MOCK_VAULT_ADDRESS: vaultAddr,
      MOCK_TOKEN_ADDRESS: tokenAddr,
      MOCK_SWAP_ADDRESS: swapAddr,
    };
    let existing = fs.readFileSync(envPath, "utf8");
    for (const [key, value] of Object.entries(addresses)) {
      const re = new RegExp(`^${key}=.*$`, "m");
      existing = re.test(existing)
        ? existing.replace(re, `${key}=${value}`)
        : `${existing.replace(/\s*$/, "")}\n${key}=${value}\n`;
    }
    fs.writeFileSync(envPath, existing);
    console.log(`Agent .env updated: ${envPath}`);
  }

  // ── Summary ──────────────────────────────────────────────────────
  console.log("\n╔══════════════════════════════════════════════════════╗");
  console.log("║               Deployment Summary                    ║");
  console.log("╠══════════════════════════════════════════════════════╣");
  console.log("║  PDRLogger:       ", loggerAddr, "  ║");
  console.log("║  PolicyRegistry:  ", registryAddr, "  ║");
  console.log("║  PolicyEnforcer:  ", enforcerAddr, "  ║");
  console.log("║  SessionTracker:  ", trackerAddr, "  ║");
  console.log("║  MockToken:       ", tokenAddr, "  ║");
  console.log("║  MockVault:       ", vaultAddr, "  ║");
  console.log("║  MockSwap:        ", swapAddr, "  ║");
  console.log("╠══════════════════════════════════════════════════════╣");
  console.log("║  ML Threshold:     75                               ║");
  console.log("║  Session Checks:   ENABLED                          ║");
  console.log("║  Window Duration:  1 hour                           ║");
  console.log("║  Max Value/Window: 10 ETH                           ║");
  console.log("║  Max Tx/Window:    20                               ║");
  console.log("║  Max Approvals:    5 (2 per spender)                ║");
  console.log("║  Rules Seeded:     8                                ║");
  console.log("╚══════════════════════════════════════════════════════╝");

  // ── Optional: verify on Polygonscan ──────────────────────────────
  if (process.env.POLYGONSCAN_API_KEY) {
    console.log("\nVerifying contracts on Polygonscan...");
    const verifications = [
      { address: loggerAddr, args: [] },
      { address: registryAddr, args: [] },
      { address: enforcerAddr, args: [registryAddr, loggerAddr, ML_THRESHOLD] },
      {
        address: trackerAddr,
        args: [
          SESSION_WINDOW_DURATION,
          SESSION_MAX_VALUE,
          SESSION_MAX_TX,
          SESSION_MAX_APPROVALS,
          SESSION_MAX_APPROVAL_PER_SPENDER,
        ],
      },
      { address: tokenAddr, args: [] },
      { address: vaultAddr, args: [] },
      { address: swapAddr, args: [] },
    ];

    for (const v of verifications) {
      try {
        await run("verify:verify", {
          address: v.address,
          constructorArguments: v.args,
        });
        console.log(`  Verified: ${v.address}`);
      } catch (err) {
        if (err.message.includes("Already Verified")) {
          console.log(`  Already verified: ${v.address}`);
        } else {
          console.log(`  Verification failed for ${v.address}: ${err.message}`);
        }
      }
    }
  } else {
    console.log("\nSkipping Polygonscan verification (set POLYGONSCAN_API_KEY to enable).");
  }

  console.log("\nDone! View contracts at: https://amoy.polygonscan.com/");
}

main()
  .then(() => process.exit(0))
  .catch((error) => {
    console.error(error);
    process.exit(1);
  });
