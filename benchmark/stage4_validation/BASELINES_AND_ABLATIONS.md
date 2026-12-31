# Baselines & Ablations Evaluation (Tasks 5.1 & 5.2)

> Generated automatically by `scripts/eval_baselines_and_ablations.py`.  
> Measured subset: 9 compilable ERC-4337 contracts (`runs/full/`, live `gpt-4o` synthesis cached under `.cache/llm_synthesis/`).  
> Note: 19/24 standalone real-world contracts in `corpus/d1_contracts/` require upstream dependency trees (`solady`, `@erc6900`, `@safe-global`, relative imports) before Slither/Forge can compile them; rows marked *Pending* are **not** fabricated.

## Summary Table

| Configuration | Cost | Contracts | Total Props / Alerts | `VIOLATED` | `HELD` | Notes / Other Outcomes |
| :--- | :---: | :---: | :---: | :---: | :---: | :--- |
| **Full SpecGuard-AA** | Paid (cached) | 9 | 23 | 2 | 11 | `UNVAL=10`, `ERR=0` |
| B1 — Fixed checklist (81 obligations) | Paid | — | — | — | — | Pending (24-D1 compilable set) |
| B2 — Closed book (no retrieval) | Paid | — | — | — | — | Pending (24-D1 compilable set) |
| B3 / A1 — Similarity-only (no IMPLIED view) | Paid | — | — | — | — | Pending (24-D1 compilable set) |
| **B4 — Slither** | Free | 9 | 168 | 0 (AA-specific) | — | Generic static alerts only (0 AA rules) |
| A2 — No trigger map | Paid | — | — | — | — | Pending (24-D1 compilable set) |
| A3 — No `unread_in_validation` fact | Paid | — | — | — | — | Pending (24-D1 compilable set) |
| **A4 — Grounding / binding gate drop count** | Free | 9 | 23 | — | — | Blocked before dispatch: `10` ({'BIND_AMBIGUOUS': 1, 'GROUNDING_DROPPED': 9}) |
| A5 — No minimization (G3 delta-debug) | Free | — | — | — | — | Pending verified witness minimization run on full D1 |

## `Full SpecGuard-AA` `template_type` Distribution

- `{'AUTH': 6, 'NONCE': 2, 'PAYMASTER': 7, 'SCOPE': 1, 'SESSION': 3, 'SIM': 4}`

## B4 — Slither Detail (Real `slither --json -` Output)

- **Total detectors emitted:** 168 across 9 contracts
- **AA-specific detectors emitted:** **0**
- **Most common generic checks:** `dead-code` (39), `assembly` (32), `missing-zero-check` (20), `divide-before-multiply` (16), `low-level-calls` (16), `solc-version` (11)

| Contract | Total Slither Alerts | AA-Specific Alerts |
| :--- | :---: | :---: |
| `CouponPaymaster.sol` | 13 | 0 |
| `CouponPaymaster_Compliant.sol` | 14 | 0 |
| `DelegatedAccount.sol` | 26 | 0 |
| `ExpirySessionAccount.sol` | 14 | 0 |
| `SessionAccount.sol` | 14 | 0 |
| `SessionAccount_Enforced.sol` | 15 | 0 |
| `SimpleAccount.sol` | 48 | 0 |
| `SimpleOwnerAccount.sol` | 14 | 0 |
| `VerifyingPaymaster.sol` | 10 | 0 |
