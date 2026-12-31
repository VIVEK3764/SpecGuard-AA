# SpecGuard-AA Stage 2 Retrieval & Applicability Corpus Statistics

> Generated automatically by `scripts/compute_retrieval_stats.py` directly from `corpus/*.json`.

**Corpus Size**: 4,278 chunks (4,215 audit chunks + 63 canonical specification chunks)  
**Unique Audit Sources (by repo URL prefix)**: 32  
**Environment View Status**: soft prior (scoped fraction < 20%; not a hard exclusionary filter)

---

## Corpus Breakdown

| Metric Dimension | Category | Count | Share (%) |
|---|---|---|---|
| **Total Chunks** | Indexed Context Units | 4,278 | 100.0% |
| **Source Type** | Pashov Audit Group | 3,294 | 77.0% |
| | Code4rena | 752 | 17.6% |
| | Sherlock | 169 | 4.0% |
| | Other Audit | 0 | 0.0% |
| | ERC-4337 Specification (`erc4337.json`) | 32 | 0.7% |
| | ERC-7562 Specification (`erc7562.json`) | 31 | 0.7% |
| **Audit Section Kind** | Description (`description`) | 2,661 | 62.2% |
| | Recommendation (`recommendation`) | 1,554 | 36.3% |
| | Canonical Standards (spec files) | 63 | 1.5% |
| **Version Scope (All)** | Explicitly Scoped (`version_uncertain=false`) | 66 | 1.5% |
| | Uncertain (`version_uncertain=true`) | 4,212 | 98.5% |
| **Version Scope (Audit)** | Scoped / Uncertain | 57 / 4,158 | 1.3% / 97.2% |
| **Version Scope (Specs)** | Scoped / Uncertain | 9 / 54 | 0.2% / 1.3% |

---

## Obligation Linking Coverage

| Metric | Value |
|---|---|
| Chunks with >= 1 linked obligation ID | 702 / 4,278 (16.4%) |
| Unique obligations covered | 81 |
| Total obligation-chunk links | 953 |
| Most concentrated obligation | `SIG-001` (103 links, 10.8% of all links) |

### Coverage by Obligation Family

| Family | Covered Obligations | Total Links |
|---|---|---|
| `AUTH` | 4 | 8 |
| `COD` | 1 | 4 |
| `DIG` | 8 | 150 |
| `EREP` | 3 | 3 |
| `LIM` | 5 | 6 |
| `MOD` | 6 | 75 |
| `OP` | 14 | 75 |
| `ORD` | 4 | 70 |
| `PAY` | 8 | 92 |
| `PRE` | 3 | 50 |
| `SES` | 7 | 229 |
| `SIG` | 5 | 133 |
| `STO` | 7 | 22 |
| `WEB` | 6 | 36 |

---

## Version Scoping Assessment (Honest Finding)

Only **66 of 4,278 chunks (1.5%)** carry definitive EntryPoint version signals (explicit version strings, distinct v0.6/v0.7 field names, `paymasterAndData` prefixes, or `initCode`/`factoryData` clues), while **4,212 chunks (98.5%)** remain indeterminate. Because the scoped fraction is well below 20%, the **environment view is treated as a soft prior rather than a hard exclusionary filter**.
