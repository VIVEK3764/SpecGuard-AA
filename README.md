# SpecGuard-AA: Formal Specification Mining & Automated Bug Verification for ERC-4337 Account Abstraction

> **Rule**: No number in this file that is not printed by a script in this repository.

[![Tests](https://img.shields.io/badge/Tests-Passing-brightgreen)](https://github.com/VIVEK3764/SpecGuard-AA/actions)
[![Python](https://img.shields.io/badge/Python-3.10%2B-blue)](https://www.python.org/)
[![Solidity](https://img.shields.io/badge/Solidity-0.8.20-lightgrey)](https://soliditylang.org/)
[![ERC-4337](https://img.shields.io/badge/Standard-ERC--4337-orange)](https://eips.ethereum.org/EIPS/eip-4337)
[![ERC-7562](https://img.shields.io/badge/Standard-ERC--7562-purple)](https://eips.ethereum.org/EIPS/eip-7562)

**SpecGuard-AA** is a research-grade framework for **automated formal specification mining, symbol binding, and multi-backend bug verification** tailored specifically to **ERC-4337 Smart Accounts, Paymasters, Factories, and Modular Modules**.

By combining static AST/IR dataflow fact extraction $E(c)$, hybrid RAG retrieval from canonical ERC specifications $C$, structured LLM property synthesis $P_{\text{raw}}$, AST symbol binding $P_{\text{bound}}$, and automated validation backends (Foundry Fuzzing, EVM Trace Monitoring, Differential Simulation), SpecGuard-AA automatically mines formal security invariants and generates standalone, reproducible Foundry test harnesses (`.t.sol`) demonstrating concrete vulnerabilities.

---

## 🏛️ System Architecture

SpecGuard-AA implements a 6-stage end-to-end specification mining and verification pipeline:

```mermaid
flowchart TD
    A["Target Contract (.sol)"] --> B["Stage 1: Fact Extraction E(c)\n(Slither AST/IR)"]
    B --> C["Stage 2: Hybrid Retrieval C\n(Dense ChromaDB + Sparse BM25)"]
    C --> D["Stage 3: Property Synthesis P_raw\n(Live Structured LLM API)"]
    D --> E["Stage 4: Normalization & Binding P_bound\n(AST Symbol & Type Checking)"]
    E --> F["Stage 5: Backend Dispatcher\n(Foundry Fuzz / Trace / DiffSim)"]
    F --> G["Stage 6: Replay & Reporting\n(CheckWitness Replay & .t.sol Harnesses)"]
```

1. **Stage 1: Fact Extraction $E(c)$ (`specguard.extractor`)**: Analyzes Solidity contracts using Slither AST/IR. Extracts contract roles, public/external interface functions, state variable role tags, and validation dataflow read/write sets (with constant/immutable filtering).
2. **Stage 2: Hybrid Retrieval $C$ (`specguard.retrieval`)**: Combines ChromaDB dense vector embeddings with BM25 sparse search and metadata role/phase filtering over canonical ERC-4337/ERC-7562 standards and audit catalogs.
3. **Stage 3: Property Synthesis $P_{\text{raw}}$ (`specguard.synthesis`)**: Synthesizes formal candidate security properties $p = (\tau, \text{role}, \text{bindings}, \text{precondition}, \text{required\_condition}, \text{source\_chunk\_ids})$ using structured LLM outputs (OpenAI GPT-4o / Anthropic Claude) with strict anti-leakage few-shot filtering (§4.3).
4. **Stage 4: Property Normalization & Binding $P_{\text{bound}}$ (`specguard.binding`)**: Validates property templates, whitelist predicates, and binds abstract symbols (e.g. `allowedTarget`, `usedCoupon`) to concrete AST state variables.
5. **Stage 5: Multi-Backend Validation Dispatch (`specguard.backends`)**:
   - **Foundry Fuzzing (`FoundryFuzzBackend`)**: Generates executable `.t.sol` fuzzing harnesses for `SESSION`, `PAYMASTER`, `AUTH`, `NONCE` properties.
   - **Trace Monitoring (`TraceMonitorBackend`)**: Monitors EVM execution traces for ERC-7562 validation scope violations (`forbiddenOpcodeExecuted`, `externalStorageAccessed`).
   - **Differential Simulation (`DifferentialSimBackend`)**: Compares off-chain mempool simulation vs on-chain execution consistency (`simulationEqualsExecution`).
6. **Stage 6: Replay Verification (`CheckWitness`) & Reporting (`specguard.reporting`)**: Enforces witness replay verification (`check_witness`), witness minimization, and generates standalone `.t.sol` reproduction scripts and evidence-backed security reports.

---

## ⚙️ Prerequisites & Installation

### 1. System Requirements
- **OS**: Windows 10/11, Linux, or macOS
- **Python**: Python 3.10 or higher
- **Solidity Compiler**: `solc` 0.8.20+
- **Foundry**: `forge` (installed via `foundryup`)

### 2. Environment Setup

Clone the repository (with pinned Solidity submodules) and install dependencies:

```bash
# Clone repository with submodules (forge-std, account-abstraction, openzeppelin-contracts)
git clone --recursive https://github.com/VIVEK3764/SpecGuard-AA.git
cd SpecGuard-AA

# Create and activate virtual environment
python -m venv venv
# On Windows:
venv\Scripts\activate
# On Linux/macOS:
source venv/bin/activate

# Install Python package in editable mode with dependencies
pip install -e .
```

#### Pinned Solidity Submodules (`lib/`)

| Submodule Path | Upstream Repository | Version / Tag | Pinned Commit |
|---|---|---|---|
| `lib/forge-std` | `foundry-rs/forge-std` | `v1.16.2-4-gc179529` | `c179529c064588ede54a0661ec3cc98219460d07` |
| `lib/account-abstraction` | `eth-infinitism/account-abstraction` | `v0.7.0` | `7af70c8993a6f42973f520ae0752386a5032abe7` |
| `lib/openzeppelin-contracts` | `OpenZeppelin/openzeppelin-contracts` | `v5.0.2` | `dbb6104ce834628e473d2173bbc9d47f81a9eec3` |

### 3. API Key Configuration

Create a `.env` file in the project root (see `.env.example`):

```env
OPENAI_API_KEY=sk-proj-your-openai-api-key-here
LLM_PROVIDER=openai
LLM_MODEL=gpt-4o
```

---

## 🚀 Quickstart & Essential Commands

### 1. Run the Full End-to-End Pipeline

Execute all 6 pipeline stages (`Solidity → E(c) → Retrieval → LLM Synthesis → Symbol Binding → Backend Validation → Evidence-Backed Security Report`) in a single command:

#### A. Session Key Target Bypass Vulnerability (`SessionAccount.sol`)
```bash
python specguard/pipeline.py contracts/src/worked_examples/SessionAccount.sol
```

#### B. Paymaster Coupon Double-Spend Replay (`CouponPaymaster.sol`)
```bash
python specguard/pipeline.py contracts/src/worked_examples/CouponPaymaster.sol
```

#### C. Session Key Expiration Bypass (`ExpirySessionAccount.sol`)
```bash
python specguard/pipeline.py contracts/src/worked_examples/ExpirySessionAccount.sol
```

#### D. Clean Account (Negative Path — 0 False Positives)
```bash
python specguard/pipeline.py contracts/src/worked_examples/SimpleOwnerAccount.sol
```

---

### 2. Run the CLI Interface

Analyze individual files or run specific steps:

```bash
# Extract facts E(c), retrieve context, synthesize properties with live LLM API call:
python -m specguard.cli contracts/src/worked_examples/SessionAccount.sol --retrieve --synthesize --live

# Save output to JSON file:
python -m specguard.cli contracts/src/worked_examples/CouponPaymaster.sol --retrieve --synthesize --live -o output_analysis.json
```

---

### 3. Run Stage 1 Benchmark Evaluation (16-Contract Dataset)

Evaluate role identification accuracy, function precision/recall, state tagging, and validation dataflow precision/recall across the 16-contract benchmark:

```bash
python benchmark/stage1_fact_extraction/eval_extraction.py
```

**Measured Benchmark Baseline**:
- **Role Accuracy**: `87.5%` (14/16)
- **Function Precision / Recall**: `73.0% / 93.1%`
- **State Tag Precision / Recall**: `61.3% / 86.4%`
- **Dataflow Read Precision / Recall**: `100.0% / 12.5%`
- **Worked Examples Dataflow Precision & Recall**:
  - `SessionAccount.sol`: `100% / 0%`
  - `CouponPaymaster.sol`: `100% / 0%`
  *(Note: The extractor finds few of the reads it should find (12.5% recall), and on the two worked examples it finds none of them (0% recall).)*

---

### 4. Run the Full Pytest Test Suite

Run all 29 automated unit and integration tests across backends, retrieval, synthesis, binding, and regression benchmarks:

```bash
pytest -v
```

---

### 5. Rebuild Specification RAG Corpus

Fetch and index real, canonical specifications from primary web sources (`ERC-4337`, `ERC-7562`, `infinitism/account-abstraction`, `33-AA-Audits` catalog):

```bash
python scripts/rebuild_corpus.py
```

---

## 📁 Repository Directory Structure

```text
SpecGuard-AA/
├── benchmark/
│   └── stage1_fact_extraction/
│       ├── contracts/              # 16 benchmark contracts (.sol)
│       ├── eval_extraction.py      # Evaluates metrics vs ground_truth.json
│       ├── ground_truth.json       # Hand-labeled ground truth facts
│       ├── EVAL_RESULTS.md         # Evaluated metrics breakdown table
│       └── FAILURE_MODES.md        # Static extraction failure taxonomy
├── contracts/
│   ├── src/
│   │   └── worked_examples/        # Target smart contracts & worked examples
│   │       ├── SessionAccount.sol
│   │       ├── CouponPaymaster.sol
│   │       ├── ExpirySessionAccount.sol
│   │       └── SimpleOwnerAccount.sol
│   └── test/
│       ├── generated/              # Auto-generated Foundry harnesses (.t.sol)
│       └── reproductions/          # Replay-verified reproduction scripts
├── corpus/                         # RAG evidence corpus (JSON vectors)
│   ├── erc4337.json
│   ├── erc7562.json
│   ├── audit_knowledge.json
│   └── MANIFEST.json
├── specguard/                      # Core SpecGuard-AA Python Package
│   ├── backends/                   # Validation backends (Fuzz, Trace, Sim)
│   │   ├── dispatcher.py
│   │   ├── foundry_fuzz.py
│   │   ├── trace_monitor.py
│   │   └── differential_sim.py
│   ├── binding/                    # AST Symbol Normalizer & Binder (Algorithm 1)
│   │   └── binder.py
│   ├── retrieval/                  # Hybrid Dense + Sparse RAG Retriever
│   │   ├── corpus.py
│   │   ├── query_builder.py
│   │   └── retriever.py
│   ├── synthesis/                  # LLM Property Synthesizer with Few-Shot Filter
│   │   └── synthesizer.py
│   ├── reporting/                  # CheckWitness Replay & Report Generator
│   │   └── reporter.py
│   ├── extractor.py                # Slither AST/IR Fact Extractor E(c)
│   ├── models.py                   # Pydantic data models
│   ├── pipeline.py                 # End-to-end pipeline orchestrator
│   └── cli.py                      # Command line interface
├── tests/                          # Automated Pytest suite
├── pyproject.toml                  # Python package configuration
└── README.md                       # Project documentation
```

---

## 🎯 Worked Examples & Bug Demonstrations

| Target Contract | Role | Primary Vulnerability | SpecGuard-AA Mined Property | Validation Backend | Verification Result |
|---|---|---|---|---|---|
| `SessionAccount.sol` | Account | Missing target check in `validateUserOp` | `target(op) == allowedTarget[K]` | `FoundryFuzz` | 🚨 **VIOLATION FOUND** (`.t.sol` generated) |
| `CouponPaymaster.sol` | Paymaster | Missing `usedCoupon` replay check in `validatePaymasterUserOp` | `validCoupon(op) AND NOT used(op.coupon)` | `FoundryFuzz` | 🚨 **VIOLATION FOUND** (`.t.sol` generated) |
| `ExpirySessionAccount.sol` | Account | Missing expiry check in `validateUserOp` | `signedBySessionKey(op, K) AND notExpired(K)` | `FoundryFuzz` | 🚨 **VIOLATION FOUND** (`.t.sol` generated) |
| `SimpleOwnerAccount.sol` | Account | Clean owner authorization (0 bugs) | `signedByOwner(op, owner)` | `FoundryFuzz` | ✅ **PROPERTY HELD** (0 False Positives) |

---

## 📜 Citation & License

This project is licensed under the MIT License. See [LICENSE](LICENSE) for details.
