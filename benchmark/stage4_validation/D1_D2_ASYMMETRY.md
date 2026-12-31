# D1 Absent vs. D2 Confirmed Findings Asymmetry (Task 4.4)

> Generated automatically by `scripts/compute_asymmetry_table.py`.  
> **D2 Source**: PROVISIONAL: intermediate `d2_ground_truth.json` (72 entries). Re-run this script once `d2_ground_truth_verified.json` (97/77/19) is committed (Task 2.1).

| Family | Obligations in Inventory | D1 `applicable_absent` Cells | D2 In-Scope Findings |
| :--- | :---: | :---: | :---: |
| `AUTH` | 4 | 0 | 0 |
| `COD` | 1 | 10 | 0 |
| `DIG` | 8 | 20 | 7 |
| `EREP` | 3 | 0 | 0 |
| `LIM` | 5 | 0 | 0 |
| `MOD` | 6 | 11 | 10 |
| `OP` | 14 | 25 | 0 |
| `ORD` | 4 | 10 | 1 |
| `PAY` | 8 | 14 | 9 |
| `PRE` | 3 | 9 | 0 |
| `SES` | 7 | 25 | 16 |
| `SIG` | 5 | 17 | 9 |
| `STO` | 7 | 10 | 1 |
| `WEB` | 6 | 1 | 0 |
| **Total** | **81** | **152** | **53** |

## Key Asymmetry Finding

Families with **at least one** `applicable_absent` violation in production D1 code yet **zero** confirmed in-scope D2 findings: `COD`, `OP`, `PRE`, `WEB`.

This gap between what contracts omit (`D1 applicable_absent`) and what public audits report (`D2`) motivates checking obligations triggered by implemented mechanisms rather than relying solely on previously reported defect classes.
