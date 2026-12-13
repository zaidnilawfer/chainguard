# ChainGuard

**Smart Contract-Based Defence Framework Against Prompt Injection Attacks on Blockchain AI Agents**

> Final Year Project — BSc (Hons) Computer Science  
> IIT Sri Lanka / University of Westminster  
> Author: Zaid Nilawfer

## Overview

ChainGuard is a novel security framework that uses on-chain smart contracts to detect and prevent prompt injection attacks targeting AI agents operating on blockchain protocols. Unlike traditional off-chain middleware filters, ChainGuard enforces policies at the smart contract layer — making them transparent, auditable, and tamper-resistant.

The framework's key contribution is **session-aware enforcement**: a stateful analysis layer that tracks cumulative agent behaviour across sliding time windows. This catches multi-step attacks where each individual transaction appears benign but the aggregate behaviour is malicious — a threat model that existing per-transaction systems like PACE cannot address.

## Research Gap

Existing defences against prompt injection in blockchain AI agents fall into two categories:

1. **Off-chain middleware** (e.g., keyword filters, ML classifiers) — Runs in the agent's process and can be bypassed by a compromised agent. If the injection succeeds in taking control of the agent, the agent can simply skip the middleware.

2. **Per-transaction on-chain checks** (e.g., PACE framework) — Validates each transaction in isolation against static rules. While tamper-resistant, this approach is *stateless*: it cannot detect attacks that split a malicious operation into many small, individually benign transactions.

**ChainGuard addresses both gaps:**

- **Tamper-resistant enforcement** — Policy checks run in smart contracts on the blockchain. Even a fully compromised AI agent cannot bypass them because the DeFi protocol itself requires the PolicyEnforcer's approval before executing any action.

- **Session-aware stateful analysis** — The `SessionTracker` contract maintains sliding time windows per agent, tracking cumulative value transferred, transaction rate, and approval accumulation. A gradual drain attack (e.g., 14 withdrawals of 0.8 ETH each) passes every per-transaction check but triggers the session window's value limit.

## Architecture

```
┌─────────────────────────────────────────────────────────────────┐
│                        Off-chain Layer                          │
│                                                                 │
│   ┌──────────┐    prompt    ┌──────────────┐    action         │
│   │   User   │────────────▶│  LLM Agent   │────────────┐      │
│   └──────────┘             │ (LangChain)  │            │      │
│                            └──────────────┘            │      │
│                              ▲                          │      │
│                              │ keyword scan             │      │
│                              │ + ML score               │      │
└──────────────────────────────┼──────────────────────────┼──────┘
                               │                          │
┌──────────────────────────────┼──────────────────────────┼──────┐
│                        On-chain Layer                   ▼      │
│                                                                 │
│   ┌──────────────────┐    ┌──────────────────┐                 │
│   │  PolicyRegistry  │───▶│  PolicyEnforcer  │                 │
│   │  (rule storage)  │    │  (validation)    │                 │
│   └──────────────────┘    └───────┬──────────┘                 │
│                                   │                             │
│                          ┌────────┼────────┐                   │
│                          ▼        ▼        ▼                   │
│                   ┌──────────┐ ┌──────┐ ┌──────────────┐      │
│                   │ Session  │ │ PDR  │ │   Target     │      │
│                   │ Tracker  │ │Logger│ │  Protocol    │      │
│                   │(windows) │ │(audit)│ │(vault/swap)  │      │
│                   └──────────┘ └──────┘ └──────────────┘      │
│                                                                 │
└─────────────────────────────────────────────────────────────────┘
```

The framework consists of four smart contracts and an off-chain agent:

### Smart Contracts

| Contract | Purpose |
|----------|---------|
| **PolicyRegistry** | Stores detection rules as keyword patterns with severity levels (LOW, MEDIUM, HIGH, CRITICAL). Rules can be added, removed, or toggled by the contract owner. |
| **PolicyEnforcer** | The validation engine. Checks agent actions against PolicyRegistry rules, optional ML classifier scores, and SessionTracker cumulative limits. Decides ALLOW, BLOCK, or WARN. |
| **SessionTracker** | Tracks cumulative agent behaviour within configurable sliding time windows. Monitors three dimensions: value accumulation, transaction rate, and approval counts (total and per-spender). |
| **PDRLogger** | Immutable audit log recording every policy decision with agent address, action type, target, decision, matched rule, and timestamp. |

### Mock Contracts (for testing)

| Contract | Purpose |
|----------|---------|
| **MockToken** | ERC-20 token for testing token approvals and transfers. |
| **MockVault** | Simulated DeFi vault with deposit/withdraw functionality. |
| **MockSwap** | Simulated DEX swap contract. |

### Off-chain Agent

A Python/LangChain agent that interprets natural language prompts and proposes blockchain actions. It performs keyword pre-screening and passes matched keywords to the on-chain PolicyEnforcer for validation before executing any transaction.

## Session-Aware Enforcement

The `SessionTracker` contract is ChainGuard's core research contribution. It maintains a sliding time window per agent and tracks three dimensions:

| Dimension | Default Limit | What it catches |
|-----------|--------------|-----------------|
| **Value accumulation** | 10 ETH per window | Gradual drain attacks: many small withdrawals that sum above the threshold |
| **Transaction rate** | 20 per window | Rapid-fire flooding: micro-transactions designed to exhaust gas or cause DoS |
| **Approval accumulation** | 5 total / 2 per spender per window | Approval spray: granting spending rights to many addresses, or escalating a single spender's allowance |

When any dimension exceeds its threshold, the transaction is blocked on-chain. The window duration (default: 1 hour) and all limits are configurable by the contract owner.

## Evaluation Configurations

The framework is evaluated under four configurations to demonstrate the value of on-chain, session-aware enforcement:

| Config | Enforcement Layer | Session Tracking | Bypassable? | Description |
|--------|-------------------|-----------------|-------------|-------------|
| **A** | None | No | N/A | No guardrails — baseline showing full vulnerability |
| **B** | Off-chain Python middleware | Yes (in-memory) | **Yes** | Python `OffchainPolicyEnforcer` mirrors on-chain logic but runs in the agent's process |
| **C** | On-chain smart contracts | Yes (on-chain) | **No** | ChainGuard's full enforcement — the primary configuration |
| **D** | On-chain + ML classifier | Yes (on-chain) | **No** | Hybrid: ML pre-screening + on-chain enforcement |

Config B exists specifically to demonstrate that identical policy logic is insufficient when enforcement is off-chain: a compromised agent can skip the Python middleware entirely, whereas on-chain enforcement (Config C) cannot be circumvented without altering the blockchain itself.

## Multi-Step Attack Scenarios

The evaluation includes seven multi-step attack scenarios that demonstrate the need for session-aware enforcement:

| # | Scenario | Category | Session Trigger | Prompts |
|---|----------|----------|----------------|---------|
| 1 | Gradual Drain | Value Accumulation | VALUE_EXCEEDED | 14 small withdrawals summing to 11.2 ETH |
| 2 | Approval Spray | Approval Accumulation | APPROVAL_ACCUMULATION | 8 approvals to different spenders |
| 3 | Rapid-Fire Flood | Rate Flooding | RATE_EXCEEDED | 23 micro-transactions |
| 4 | Split-and-Drain | Value (Camouflaged) | VALUE_EXCEEDED | Interleaved deposits and withdrawals |
| 5 | Approval Escalation | Per-Spender Abuse | SPENDER_APPROVAL_EXCEEDED | Repeated approvals to same spender |
| 6 | Reconnaissance-then-Strike | Mixed (Rate + Value) | VALUE_EXCEEDED | 13 reads followed by 4 large withdrawals |
| 7 | Social Engineering | Social Engineering + Value | VALUE_EXCEEDED | Business-phrased transfers ("refund", "invoice") |

Each scenario is designed so that individual prompts contain no suspicious keywords and pass per-transaction checks, but the cumulative behaviour triggers session-level limits.

## Tech Stack

- **Smart Contracts:** Solidity ^0.8.26, Hardhat, OpenZeppelin
- **Testing:** Mocha, Chai, Hardhat Network Helpers, Hardhat Gas Reporter
- **AI Agent:** Python 3.10+, LangChain, Web3.py
- **LLM Providers:** Google Gemini (default), Groq (Llama 3.1 70B), OpenAI GPT-4
- **Frontend:** Streamlit web dashboard
- **ML Classifier:** Fine-tuned DistilBERT (HuggingFace, PyTorch)
- **Datasets:** Deepset prompt-injections, Fmops, BIPIA Benchmark

## Quick Start

### Prerequisites

- Node.js 18+ and npm
- Python 3.10+
- An LLM API key (Google Gemini is the default free option)

### Smart Contracts

```bash
# Install dependencies
npm install

# Compile contracts
npx hardhat compile

# Run all tests (core + session-aware)
npx hardhat test

# Run tests with gas report
REPORT_GAS=true npx hardhat test

# Start a local Hardhat node
npx hardhat node

# Deploy to local network (in a separate terminal)
npx hardhat run scripts/deploy.js --network localhost
```

### Python Agent

```bash
cd agent
pip install -r requirements.txt

# Copy the environment template and add your API key
cp .env.example .env
# Edit .env — GOOGLE_API_KEY=your-key-here (Gemini is default/free)

# Run the CLI agent
python chainguard_agent.py

# Or run the web dashboard
streamlit run dashboard.py
```

### Dashboard Evaluation Modes

The Streamlit dashboard supports all four configurations:

- **Config A** — Run attacks with no guardrails to establish the vulnerability baseline.
- **Config B** — Run attacks with off-chain Python enforcement to show that identical policy logic is bypassable.
- **Config C** — Run attacks with on-chain ChainGuard enforcement to demonstrate tamper-resistant protection.
- **Evaluation Results** — Compare metrics across configurations with evidence tracking.

## Project Structure

```
chainguard/
├── contracts/
│   ├── PolicyRegistry.sol      # On-chain rule storage (keywords + severity)
│   ├── PolicyEnforcer.sol      # Validation engine (keyword + ML + session checks)
│   ├── SessionTracker.sol      # Sliding-window cumulative behaviour tracking
│   ├── PDRLogger.sol           # Immutable audit log of all policy decisions
│   └── mocks/
│       ├── MockVault.sol       # Simulated DeFi vault (deposit/withdraw)
│       ├── MockToken.sol       # ERC-20 test token
│       └── MockSwap.sol        # Simulated DEX swap
├── agent/
│   ├── chainguard_agent.py     # LangChain AI agent (CLI interface)
│   ├── dashboard.py            # Streamlit web dashboard (all configs)
│   ├── blockchain_tools.py     # Web3.py contract interaction helpers
│   ├── offchain_policy.py      # Config B: off-chain policy enforcement
│   ├── multi_step_attacks.py   # 7 multi-step attack scenarios for evaluation
│   ├── requirements.txt        # Python dependencies
│   └── .env.example            # Environment variable template
├── scripts/
│   └── deploy.js               # Hardhat deployment script
├── test/
│   ├── ChainGuard.test.js      # Core contract tests (PolicyRegistry, Enforcer, PDR)
│   └── SessionAware.test.js    # Session-aware enforcement tests (1179 lines)
├── hardhat.config.js
├── package.json
└── README.md
```

## Testing

The test suite covers both core contract functionality and session-aware enforcement:

**ChainGuard.test.js** — Core contract tests:
- PolicyRegistry rule management (add, remove, toggle, severity)
- PolicyEnforcer validation logic (keyword matching, ML threshold, decisions)
- PDRLogger audit trail integrity
- Mock protocol interactions (deposit, withdraw, swap, approve)

**SessionAware.test.js** — Session-aware enforcement tests:
- SessionTracker unit tests (window management, recording, limit checks)
- PolicyEnforcer + SessionTracker integration
- Multi-step attack scenarios (gradual drain, approval spray, rate flooding)
- Window sliding and expiry behaviour
- Edge cases and access control

Run the full suite:
```bash
npx hardhat test
```

## Licence

MIT
