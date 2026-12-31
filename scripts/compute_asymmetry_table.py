# SPDX-License-Identifier: MIT
"""
Generate benchmark/stage4_validation/D1_D2_ASYMMETRY.md (Task 4.4).
Compares D1 applicable_absent cell counts against D2 confirmed in-scope findings per family.

Uses the currently committed D2 file: prefers corpus/phase_d/d2_ground_truth_verified.json
if present, otherwise falls back transparently to intermediate corpus/phase_d/d2_ground_truth.json.
"""

from __future__ import annotations

import json
from collections import Counter
from pathlib import Path

ROOT_DIR = Path(__file__).resolve().parent.parent
D1_PATH = ROOT_DIR / "corpus" / "phase_d" / "d1_labels_ALL.json"
D2_VERIFIED_PATH = ROOT_DIR / "corpus" / "phase_d" / "d2_ground_truth_verified.json"
D2_INTERMEDIATE_PATH = ROOT_DIR / "corpus" / "phase_d" / "d2_ground_truth.json"
OUT_PATH = ROOT_DIR / "benchmark" / "stage4_validation" / "D1_D2_ASYMMETRY.md"


def main() -> None:
    d1 = json.loads(D1_PATH.read_text(encoding="utf-8"))
    if D2_VERIFIED_PATH.exists():
        d2_path = D2_VERIFIED_PATH
        status_note = "Verified D2 ground truth (`d2_ground_truth_verified.json`)."
    else:
        d2_path = D2_INTERMEDIATE_PATH
        status_note = (
            "PROVISIONAL: intermediate `d2_ground_truth.json` (72 entries). "
            "Re-run this script once `d2_ground_truth_verified.json` (97/77/19) is committed (Task 2.1)."
        )

    d2_raw = json.loads(d2_path.read_text(encoding="utf-8"))
    d2 = d2_raw["findings"] if isinstance(d2_raw, dict) and "findings" in d2_raw else d2_raw
    d1_obs: Counter[str] = Counter()
    d1_abs: Counter[str] = Counter()
    for oid in d1["contracts"][0]["labels"]:
        d1_obs[oid.split("-", 1)[0]] += 1
    for c in d1["contracts"]:
        for oid, meta in c["labels"].items():
            if meta.get("label") == "applicable_absent":
                d1_abs[oid.split("-", 1)[0]] += 1

    d2_total_in_scope = 0
    d2_fam: Counter[str] = Counter()
    for entry in d2:
        if entry.get("in_scope"):
            d2_total_in_scope += 1
            oid = str(entry.get("obligation_id") or "")
            if oid:
                d2_fam[oid.split("-", 1)[0]] += 1

    all_fams = sorted(set(d1_obs) | set(d2_fam))
    rows = []
    zero_d2_with_d1_abs = []
    for fam in all_fams:
        abs_cnt = d1_abs[fam]
        f_cnt = d2_fam[fam]
        if abs_cnt > 0 and f_cnt == 0:
            zero_d2_with_d1_abs.append(fam)
        rows.append(f"| `{fam}` | {d1_obs[fam]} | {abs_cnt} | {f_cnt} |")

    total_d1_abs = sum(d1_abs.values())
    OUT_PATH.parent.mkdir(parents=True, exist_ok=True)
    md = f"""# D1 Absent vs. D2 Confirmed Findings Asymmetry (Task 4.4)

> Generated automatically by `scripts/compute_asymmetry_table.py`.  
> **D2 Source**: {status_note}

| Family | Obligations in Inventory | D1 `applicable_absent` Cells | D2 In-Scope Findings |
| :--- | :---: | :---: | :---: |
{chr(10).join(rows)}
| **Total** | **{sum(d1_obs.values())}** | **{total_d1_abs}** | **{d2_total_in_scope}** |

## Key Asymmetry Finding

Families with **at least one** `applicable_absent` violation in production D1 code yet **zero** confirmed in-scope D2 findings: {', '.join(f'`{f}`' for f in zero_d2_with_d1_abs) if zero_d2_with_d1_abs else 'none'}.

This gap between what contracts omit (`D1 applicable_absent`) and what public audits report (`D2`) motivates checking obligations triggered by implemented mechanisms rather than relying solely on previously reported defect classes.
"""
    OUT_PATH.write_text(md, encoding="utf-8")
    print(f"D2 source: {d2_path.name} ({len(d2)} total, {d2_total_in_scope} in_scope)")
    print(f"D1 absent total: {total_d1_abs} | zero-D2-but-absent-in-D1: {zero_d2_with_d1_abs}")
    print(f"Wrote {OUT_PATH}")


if __name__ == "__main__":
    main()
