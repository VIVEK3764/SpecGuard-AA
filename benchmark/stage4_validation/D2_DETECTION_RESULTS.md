# D2 Before/After Pair Detection Matrix (Task 4.3)

> Generated automatically by `scripts/generate_d2_detection_table.py` from `corpus/phase_d/d2_ground_truth_verified.json`.  
> Every pair below passed `scripts/verify_d2_pairs.py` against full upstream git clones (`clean` diff AND touches a D1-labelled contract).

## Dataset Summary

- **Total D2 entries:** 96 (`77` in scope)
- **Pair verification classification:** {'broad': 5, 'clean': 65, 'contest_snapshot': 23, 'no_source_change': 2, 'very_broad': 1}
- **Runnable pairs verified:** **19** (`kernel-v3`: 13, `modular-account`: 6)
- **Evidence tier split among 19 pairs:** Tier 1 = 0, Tier 2 = 5, Tier 3 = 14

## Five-Category Outcome Accounting

Per Task 4.3, `UNVALIDATABLE` and `HARNESS_ERROR` are tracked separately from misses (`HELD` at vulnerable commit):

| Outcome Category | Count | Meaning |
| :--- | :---: | :--- |
| True detection (`VIOLATED` vuln / `HELD` fixed) | 0 | Verified witness catches bug and clears on fix |
| False positive (`VIOLATED` both) | 0 | Still fires after fix |
| Miss (`HELD` both) | 0 | Ran both commits cleanly and missed bug |
| `UNVALIDATABLE` (environment/dependency blocked) | 19 | Historical commit dependency tree / solc version not installed locally |
| `HARNESS_ERROR` | 0 | Compiled and attempted harness failed |

> **Honest status note:** All 19 commits exist locally in `~/d2_repos/` and have verified parent/fix diffs, but historical checkout compilation requires upstream Soldeer (`kernel-v3`, `solc 0.8.33`, AA v0.9) and pinned submodule/npm trees (`modular-account`, `solc 0.8.28`, `webauthn-sol`, `@erc6900`). None of the 19 are counted as misses or detections until those per-commit toolchains are built.

## All 19 Verified Runnable Pairs

| # | Finding ID | Obligation | Tier | Repo | Vuln → Fix | D1 Contract Touched | Status | Notes |
| :---: | :--- | :--- | :---: | :--- | :--- | :--- | :---: | :--- |
| 1 | `COMMIT-KERNEL-V-58db8e0` | `DIG-001` | T3 | `kernel-v3` | `8a66100b` → `58db8e0d` | `src/core/ValidationManager.sol` | `UNVALIDATABLE` | Upstream uses Soldeer/`solc 0.8.33` + AA v0.9 dependencies |
| 2 | `COMMIT-KERNEL-V-4a82d11` | `DIG-007` | T3 | `kernel-v3` | `8ceebf0f` → `4a82d118` | `src/core/ModuleManager.sol` | `UNVALIDATABLE` | Upstream uses Soldeer/`solc 0.8.33` + AA v0.9 dependencies |
| 3 | `COMMIT-KERNEL-V-7f55374` | `MOD-001` | T3 | `kernel-v3` | `35f65fe4` → `7f553742` | `src/core/ModuleManager.sol` | `UNVALIDATABLE` | Upstream uses Soldeer/`solc 0.8.33` + AA v0.9 dependencies |
| 4 | `COMMIT-KERNEL-V-0e1c950` | `MOD-003` | T3 | `kernel-v3` | `d1916109` → `0e1c950e` | `src/Kernel.sol` | `UNVALIDATABLE` | Upstream uses Soldeer/`solc 0.8.33` + AA v0.9 dependencies |
| 5 | `COMMIT-KERNEL-V-8b3e9f2` | `MOD-004` | T3 | `kernel-v3` | `b11d1e72` → `8b3e9f22` | `src/Kernel.sol` | `UNVALIDATABLE` | Upstream uses Soldeer/`solc 0.8.33` + AA v0.9 dependencies |
| 6 | `COMMIT-KERNEL-V-5fbfcaa` | `MOD-005` | T3 | `kernel-v3` | `36db2894` → `5fbfcaa7` | `src/core/ValidationManager.sol` | `UNVALIDATABLE` | Upstream uses Soldeer/`solc 0.8.33` + AA v0.9 dependencies |
| 7 | `COMMIT-KERNEL-V-5695f19` | `MOD-006` | T3 | `kernel-v3` | `7750c812` → `5695f190` | `src/core/ValidationManager.sol` | `UNVALIDATABLE` | Upstream uses Soldeer/`solc 0.8.33` + AA v0.9 dependencies |
| 8 | `COMMIT-KERNEL-V-c1d6ccb` | `MOD-006` | T3 | `kernel-v3` | `b11d1e72` → `c1d6ccbf` | `src/core/ValidationManager.sol` | `UNVALIDATABLE` | Upstream uses Soldeer/`solc 0.8.33` + AA v0.9 dependencies |
| 9 | `COMMIT-KERNEL-V-ec30499` | `OP-070` | T3 | `kernel-v3` | `b11d1e72` → `ec304991` | `src/Kernel.sol, src/core/ValidationManager.sol` | `UNVALIDATABLE` | Upstream uses Soldeer/`solc 0.8.33` + AA v0.9 dependencies |
| 10 | `COMMIT-KERNEL-V-a836274` | `SES-004` | T3 | `kernel-v3` | `d4a0df35` → `a8362744` | `src/lib/Lib4337.sol` | `UNVALIDATABLE` | Upstream uses Soldeer/`solc 0.8.33` + AA v0.9 dependencies |
| 11 | `COMMIT-KERNEL-V-79e53b4` | `SES-007` | T3 | `kernel-v3` | `324e120d` → `79e53b45` | `src/Kernel.sol` | `UNVALIDATABLE` | Upstream uses Soldeer/`solc 0.8.33` + AA v0.9 dependencies |
| 12 | `COMMIT-KERNEL-V-20cce05` | `SIG-001` | T3 | `kernel-v3` | `9d820af8` → `20cce05b` | `src/core/ModuleManager.sol, src/core/ValidationManager.sol` | `UNVALIDATABLE` | Upstream uses Soldeer/`solc 0.8.33` + AA v0.9 dependencies |
| 13 | `COMMIT-KERNEL-V-e850e7a` | `SIG-001` | T3 | `kernel-v3` | `23feac47` → `e850e7aa` | `src/KernelFactory.sol` | `UNVALIDATABLE` | Upstream uses Soldeer/`solc 0.8.33` + AA v0.9 dependencies |
| 14 | `COMMIT-MODULAR--b74a497` | `DIG-008` | T3 | `modular-account` | `d7137244` → `b74a497d` | `src/account/ModularAccountBase.sol` | `UNVALIDATABLE` | Upstream requires `solc 0.8.28` + git submodules / npm deps |
| 15 | `COMMIT-MODULAR--48a77f0` | `MOD-003` | T2 | `modular-account` | `9642850b` → `48a77f0b` | `src/account/ModularAccountBase.sol` | `UNVALIDATABLE` | Upstream requires `solc 0.8.28` + git submodules / npm deps |
| 16 | `COMMIT-MODULAR--f1d7fc5` | `MOD-003` | T2 | `modular-account` | `585c348c` → `f1d7fc51` | `src/account/ModularAccountBase.sol` | `UNVALIDATABLE` | Upstream requires `solc 0.8.28` + git submodules / npm deps |
| 17 | `COMMIT-MODULAR--37cd0f1` | `PAY-003` | T2 | `modular-account` | `cd5433a9` → `37cd0f18` | `src/account/ModularAccountBase.sol` | `UNVALIDATABLE` | Upstream requires `solc 0.8.28` + git submodules / npm deps |
| 18 | `COMMIT-MODULAR--585c348` | `SES-002` | T2 | `modular-account` | `0733d400` → `585c348c` | `src/account/ModularAccountBase.sol` | `UNVALIDATABLE` | Upstream requires `solc 0.8.28` + git submodules / npm deps |
| 19 | `COMMIT-MODULAR--d4d9a23` | `SES-004` | T2 | `modular-account` | `37cd0f18` → `d4d9a23b` | `src/account/ModularAccountBase.sol` | `UNVALIDATABLE` | Upstream requires `solc 0.8.28` + git submodules / npm deps |
