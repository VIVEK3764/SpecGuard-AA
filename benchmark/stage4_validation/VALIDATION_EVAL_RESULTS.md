# Worked-Examples Validation Smoke Results (Task 3.4)

> Generated automatically by `scripts/run_worked_examples_eval.py` (cache/no-LLM mode using live Slither, Foundry, and Anvil `debug_traceCall`).

**Matched Expected Outcome**: 13 / 13

## Outcome Distribution

| Outcome | Count |
| :--- | :---: |
| `HELD` | 6 |
| `VIOLATED` | 7 |

## Per-Fixture Results

| Contract | Property ID | Backend | Binding Status | Expected | Actual Outcome | Match | Time | Detail |
| :--- | :--- | :--- | :---: | :---: | :---: | :---: | :---: | :--- |
| `SessionAccount.sol` | `SMOKE-SES-TARGET` | `FoundryFuzzBackend` | `RESOLVED` | `VIOLATED` | `VIOLATED` | YES | 6.27s | SMOKE_SES_TARGET |
| `SessionAccount_Enforced.sol` | `SMOKE-SES-ENFORCED` | `FoundryFuzzBackend` | `RESOLVED` | `HELD` | `HELD` | YES | 6.92s |  |
| `ExpirySessionAccount.sol` | `SMOKE-SES-EXPIRY` | `FoundryFuzzBackend` | `RESOLVED` | `VIOLATED` | `VIOLATED` | YES | 7.62s | SMOKE_SES_EXPIRY |
| `DelegatedAccount.sol` | `SMOKE-DEL-TARGET` | `FoundryFuzzBackend` | `RESOLVED` | `VIOLATED` | `VIOLATED` | YES | 8.31s | SMOKE_DEL_TARGET |
| `CouponPaymaster.sol` | `SMOKE-PM-REPLAY` | `FoundryFuzzBackend` | `RESOLVED` | `VIOLATED` | `VIOLATED` | YES | 7.56s | SMOKE_PM_REPLAY |
| `CouponPaymaster_Compliant.sol` | `SMOKE-PM-COMP` | `FoundryFuzzBackend` | `RESOLVED` | `HELD` | `HELD` | YES | 7.61s |  |
| `SimpleOwnerAccount.sol` | `SMOKE-AUTH-CLEAN` | `FoundryFuzzBackend` | `RESOLVED` | `HELD` | `HELD` | YES | 8.35s |  |
| `CouponPaymaster.sol` | `SMOKE-BUNDLE-VULN` | `DifferentialSimBackend` | `RESOLVED` | `VIOLATED` | `VIOLATED` | YES | 8.93s | SMOKE_BUNDLE_VULN |
| `CouponPaymaster_Compliant.sol` | `SMOKE-BUNDLE-COMP` | `DifferentialSimBackend` | `RESOLVED` | `HELD` | `HELD` | YES | 9.22s |  |
| `ScopeAccountViolating.sol` | `SMOKE-SCOPE-VIOL` | `TraceMonitorBackend` | `RESOLVED` | `VIOLATED` | `VIOLATED` | YES | 3.33s | OP-011 |
| `ScopeAccountTwoLevelInternal.sol` | `SMOKE-SCOPE-2LVL` | `TraceMonitorBackend` | `RESOLVED` | `VIOLATED` | `VIOLATED` | YES | 3.38s | OP-011 |
| `ScopeAccountBalancesVar.sol` | `SMOKE-SCOPE-BALVAR` | `TraceMonitorBackend` | `RESOLVED` | `HELD` | `HELD` | YES | 3.07s |  |
| `ScopeAccountCompliant.sol` | `SMOKE-SCOPE-COMP` | `TraceMonitorBackend` | `RESOLVED` | `HELD` | `HELD` | YES | 2.94s |  |
