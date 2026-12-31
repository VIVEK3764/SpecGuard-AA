# Backend Coverage by Obligation Family (Task 3.3)

> Generated automatically by `scripts/generate_backend_coverage.py` from `corpus/phase_d/d1_labels_ALL.json`.

**Active Backends**: `FoundryFuzzBackend`, `TraceMonitorBackend` (Anvil `debug_traceCall` + `EntryPointSimulations` fallback), `DifferentialSimBackend` (`EntryPointSimulations.handleOps`, parameterized `n >= 2`).  
Note: `FoundryFuzzBackend` contains **zero** occurrences of `handleOps`; cross-operation bundle validation is performed exclusively by `DifferentialSimBackend`.

| Family | Obligations | D1 Absent Cells | Backend(s) | Reachable | Notes / Limitations |
| :--- | :---: | :---: | :--- | :---: | :--- |
| `AUTH` | 4 | 0 | FoundryFuzzBackend | Partial | Account/validator authorization checks via validateUserOp; EIP-7702 delegation lifecycle is out of scope. |
| `COD` | 1 | 10 | None (Unreachable) | No | COD-010 compares EXTCODEHASH across two bundle validations; no active backend snapshots code hashes between rounds. |
| `DIG` | 8 | 20 | FoundryFuzzBackend | Partial | Local-digest path binding is modeled for SESSION/AUTH tests; dedicated differential single-field BIND harness is not yet implemented. |
| `EREP` | 3 | 0 | None (Unreachable) | No | EREP-050/055/070 require bundler stake lookup and multi-round gas/context comparison; no active backend checks reputation/context drift. |
| `LIM` | 5 | 0 | None (Unreachable) | No | LIM-020/030 require EntryPoint context-size and gas-slack enforcement across bundle simulation; not yet asserted in any backend. |
| `MOD` | 6 | 11 | None (Unreachable) | No | ERC-7579/6900 module install/uninstall, type confusion, and plugin dispatch lack a general execution harness (target binding returns UNVALIDATABLE). |
| `OP` | 14 | 25 | TraceMonitorBackend | Partial | Anvil debug_traceCall catches OP-011, OP-012, OP-013, OP-041, OP-061, OP-080 on single-op validation; OP-020/051-055/062/070 need bundler/precompile semantics. |
| `ORD` | 4 | 10 | DifferentialSimBackend | Partial | Bundle ordering / two-loop consumption ordering via EntryPointSimulations.handleOps (default n=2) covers single-use paymaster resources; arbitrary state ordering is not generalized. |
| `PAY` | 8 | 14 | FoundryFuzzBackend / DifferentialSimBackend | Partial | Coupon replay is checked directly against a real EntryPoint + depositTo (FoundryFuzz) and in a 2-op handleOps bundle (DifferentialSim); ERC-20/oracle paymasters need external token/price mocks. |
| `PRE` | 3 | 9 | None (Unreachable) | No | Pre-deployment / counterfactual / initCode factory obligations have no active backend harness. |
| `SES` | 7 | 25 | FoundryFuzzBackend | Yes (for CLASSIC/BATCH/ERC-7579/raw20) | Fuzzes unauthorized targets and expired timestamps using real keys/vm.sign and derived admin setters; plugin-dispatched accounts return UNVALIDATABLE. |
| `SIG` | 5 | 17 | FoundryFuzzBackend | Partial | Unauthorized signer rejection is fuzzed via bound private keys + vm.sign; ERC-1271 / malleability edge cases are not yet separate obligation templates. |
| `STO` | 7 | 10 | TraceMonitorBackend | Partial | Anvil debug_traceCall tracks storage slot ownership for STO-010/STO-021; STO-022/031-033 (staked entity & initCode rules) and STO-040 are not fully automated. |
| `WEB` | 6 | 1 | None (Unreachable) | No | WebAuthn / P-256 (secp256r1) ceremony, clientDataJSON challenge binding, and r/s range checks have no backend harness. |

## Unreachable Families (Explicit Limitation)

No active backend can currently validate these **6 obligation families**: `COD`, `EREP`, `LIM`, `MOD`, `PRE`, `WEB`.

Their obligations remain in the D1/inventory counts so recall denominators stay honest rather than inflating coverage by omitting hard families.
