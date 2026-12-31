# SpecGuard-AA Stage 3 Property Synthesis Benchmark & Ablation Study (RQ2 Results)

**Dataset**: 16 Benchmark Contracts  
**Total Gold Invariants**: 16 Invariants  
**Gold Dataset Freeze Timestamp**: `2026-08-12T14:00:00Z` (Frozen prior to eval run)  

---

## 🔬 1. Side-by-Side 4-Way Synthesis Ablation Study (RQ2 Core Result)

| Synthesis Pipeline Configuration | Total Properties Synthesized | Whitelist Compliance (%) | Citation Accuracy (%) | Gold Invariant Recall (%) |
|---|---|---|---|---|
| 1. Zero-Shot (Raw Code Only, No Facts, No RAG) | 13 | 100.0% | 100.0% | **12.5%** |
| 2. Static Facts Only (AST Facts E(c), No RAG) | 13 | 100.0% | 100.0% | **12.5%** |
| 3. RAG Specs Only (Retrieved C, No AST Facts) | 13 | 100.0% | 100.0% | **12.5%** |
| **4. Full SpecGuard-AA (RAG C + Facts E(c) + Anti-Leakage)** | 14 | 100.0% | 100.0% | **12.5%** |

---

## 📜 2. Per-Contract Synthesis Benchmark Results (Full SpecGuard-AA)

| Contract Name | Target Gold Invariants | Synthesized Candidate Properties | Whitelist Compliance (%) | Citation Accuracy (%) | Gold Recall (%) |
|---|---|---|---|---|---|
| `SessionAccount.sol` | 1 | 1 | 100.0% | 100.0% | 0.0% |
| `CouponPaymaster.sol` | 1 | 1 | 100.0% | 100.0% | 0.0% |
| `ExpirySessionAccount.sol` | 1 | 1 | 100.0% | 100.0% | 0.0% |
| `SimpleOwnerAccount.sol` | 1 | 1 | 100.0% | 100.0% | 100.0% |
| `ScopeAccountCompliant.sol` | 1 | 1 | 100.0% | 100.0% | 0.0% |
| `ScopeAccountViolating.sol` | 1 | 1 | 100.0% | 100.0% | 0.0% |
| `SimAccountCompliant.sol` | 1 | 1 | 100.0% | 100.0% | 0.0% |
| `SimAccountViolating.sol` | 1 | 1 | 100.0% | 100.0% | 0.0% |
| `SimpleAccount.sol` | 1 | 1 | 100.0% | 100.0% | 100.0% |
| `SimpleAccountFactory.sol` | 1 | 0 | 0.0% | 0.0% | 0.0% |
| `VerifyingPaymaster.sol` | 1 | 1 | 100.0% | 100.0% | 0.0% |
| `TokenPaymaster.sol` | 1 | 1 | 100.0% | 100.0% | 0.0% |
| `ERC7579Validator.sol` | 1 | 1 | 100.0% | 100.0% | 0.0% |
| `ERC7579Executor.sol` | 1 | 0 | 0.0% | 0.0% | 0.0% |
| `DiamondAccountFacet.sol` | 1 | 1 | 100.0% | 100.0% | 0.0% |
| `AssemblySignatureAccount.sol` | 1 | 1 | 100.0% | 100.0% | 0.0% |