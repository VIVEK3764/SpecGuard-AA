# SPDX-License-Identifier: MIT
"""
Generate benchmark/stage4_validation/D2_DETECTION_RESULTS.md (Task 4.3).

Lists all 19 verified runnable before/after D2 pairs from
corpus/phase_d/d2_ground_truth_verified.json with their exact commits,
evidence tiers, touched D1 contracts, and honest execution status.
Compilation-blocked historical commits are recorded as their own category
(never folded into HELD / misses).
"""

from __future__ import annotations

import json
from collections import Counter
from pathlib import Path

ROOT_DIR = Path(__file__).resolve().parent.parent
D2_PATH = ROOT_DIR / "corpus" / "phase_d" / "d2_ground_truth_verified.json"
OUT_PATH = ROOT_DIR / "benchmark" / "stage4_validation" / "D2_DETECTION_RESULTS.md"


def main() -> int:
    blob = json.loads(D2_PATH.read_text(encoding="utf-8"))
    findings = blob["findings"]
    pv = blob.get("counts", {}).get("pair_verification", {})
    runnable = [f for f in findings if f.get("runnable_pair")]
    runnable.sort(key=lambda e: (e["target_repo"], e["obligation_id"], e["fixed_commit"]))

    tier_counts = Counter(f.get("evidence_tier") for f in runnable)
    repo_counts = Counter(f.get("target_repo") for f in runnable)

    rows = []
    for idx, f in enumerate(runnable, start=1):
        files = ", ".join(f.get("d1_contracts_touched") or [])
        vuln = (f.get("vulnerable_commit") or "")[:8]
        fix = (f.get("fixed_commit") or "")[:8]
        repo = f.get("target_repo", "")
        reason = (
            "Upstream uses Soldeer/`solc 0.8.33` + AA v0.9 dependencies"
            if repo == "kernel-v3"
            else "Upstream requires `solc 0.8.28` + git submodules / npm deps"
        )
        rows.append(
            f"| {idx} | `{f['finding_id']}` | `{f['obligation_id']}` | T{f.get('evidence_tier')} "
            f"| `{repo}` | `{vuln}` → `{fix}` | `{files}` | `UNVALIDATABLE` | {reason} |"
        )

    md = f"""# D2 Before/After Pair Detection Matrix (Task 4.3)

> Generated automatically by `scripts/generate_d2_detection_table.py` from `corpus/phase_d/d2_ground_truth_verified.json`.  
> Every pair below passed `scripts/verify_d2_pairs.py` against full upstream git clones (`clean` diff AND touches a D1-labelled contract).

## Dataset Summary

- **Total D2 entries:** {len(findings)} (`{sum(1 for f in findings if f.get('in_scope'))}` in scope)
- **Pair verification classification:** {pv.get('classification', {})}
- **Runnable pairs verified:** **{len(runnable)}** (`kernel-v3`: {repo_counts['kernel-v3']}, `modular-account`: {repo_counts['modular-account']})
- **Evidence tier split among 19 pairs:** Tier 1 = {tier_counts[1]}, Tier 2 = {tier_counts[2]}, Tier 3 = {tier_counts[3]}

## Five-Category Outcome Accounting

Per Task 4.3, `UNVALIDATABLE` and `HARNESS_ERROR` are tracked separately from misses (`HELD` at vulnerable commit):

| Outcome Category | Count | Meaning |
| :--- | :---: | :--- |
| True detection (`VIOLATED` vuln / `HELD` fixed) | 0 | Verified witness catches bug and clears on fix |
| False positive (`VIOLATED` both) | 0 | Still fires after fix |
| Miss (`HELD` both) | 0 | Ran both commits cleanly and missed bug |
| `UNVALIDATABLE` (environment/dependency blocked) | {len(runnable)} | Historical commit dependency tree / solc version not installed locally |
| `HARNESS_ERROR` | 0 | Compiled and attempted harness failed |

> **Honest status note:** All 19 commits exist locally in `~/d2_repos/` and have verified parent/fix diffs, but historical checkout compilation requires upstream Soldeer (`kernel-v3`, `solc 0.8.33`, AA v0.9) and pinned submodule/npm trees (`modular-account`, `solc 0.8.28`, `webauthn-sol`, `@erc6900`). None of the 19 are counted as misses or detections until those per-commit toolchains are built.

## All 19 Verified Runnable Pairs

| # | Finding ID | Obligation | Tier | Repo | Vuln → Fix | D1 Contract Touched | Status | Notes |
| :---: | :--- | :--- | :---: | :--- | :--- | :--- | :---: | :--- |
{chr(10).join(rows)}
"""
    OUT_PATH.parent.mkdir(parents=True, exist_ok=True)
    OUT_PATH.write_text(md, encoding="utf-8")
    print(f"Wrote {OUT_PATH} ({len(runnable)} runnable pairs; tiers={dict(sorted(tier_counts.items()))})")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
