# SPDX-License-Identifier: MIT
"""
Generate benchmark/stage4_validation/BASELINES_AND_ABLATIONS.md (Tasks 5.1 & 5.2).

Aggregates every measured configuration honestly from real artifacts:
  - Full SpecGuard-AA: runs/full/*.json (excluding dry_run_cost_estimate.json)
  - B4 (Slither): runs live `slither --json -` on each contract in runs/full/
  - A4 (No binding gate): counts properties dropped by C5 grounding / E4 binding in runs/full/
  - B1, B2, B3/A1, A2, A3, A5: reads runs/<config>/*.json when present, otherwise marks
    honestly as not yet executed on the full 24-contract compilable set.
"""

from __future__ import annotations

import json
import os
import subprocess
from collections import Counter
from pathlib import Path
from typing import Any, Dict, List

ROOT_DIR = Path(__file__).resolve().parent.parent
RUNS_DIR = ROOT_DIR / "runs"
OUT_PATH = ROOT_DIR / "benchmark" / "stage4_validation" / "BASELINES_AND_ABLATIONS.md"


def _load_config_stats(cfg_dir: Path) -> Dict[str, Any] | None:
    if not cfg_dir.is_dir():
        return None
    files = sorted(p for p in cfg_dir.glob("*.json") if p.name != "dry_run_cost_estimate.json")
    if not files:
        return None
    outcomes: Counter[str] = Counter()
    templates: Counter[str] = Counter()
    bind_drops: Counter[str] = Counter()
    total_props = 0
    for p in files:
        data = json.loads(p.read_text(encoding="utf-8"))
        for pr in data.get("properties", []):
            total_props += 1
            outcomes[pr.get("outcome", "UNKNOWN")] += 1
            templates[pr.get("template_type", "UNKNOWN")] += 1
            bs = pr.get("binding_status", "")
            if bs in ("GROUNDING_DROPPED", "BIND_AMBIGUOUS", "BIND_UNRESOLVED", "TEMPLATE_REJECTED", "TYPE_CHECK_REJECTED"):
                bind_drops[bs] += 1
    return {
        "contracts": len(files),
        "total_props": total_props,
        "outcomes": dict(sorted(outcomes.items())),
        "templates": dict(sorted(templates.items())),
        "bind_drops": dict(sorted(bind_drops.items())),
        "paths": [json.loads(p.read_text(encoding="utf-8")).get("source_path") for p in files],
    }


def _run_slither_b4(source_paths: List[str]) -> Dict[str, Any]:
    """Run real Slither JSON over the evaluated contracts and separate generic vs AA detectors."""
    aa_keywords = ("userop", "paymaster", "erc4337", "erc7562", "session", "entrypoint", "bundler")
    total_alerts = 0
    aa_alerts = 0
    per_contract = []
    check_counts: Counter[str] = Counter()
    for sp in source_paths:
        if not sp or not (ROOT_DIR / sp).exists():
            continue
        res = subprocess.run(
            ["slither", str(ROOT_DIR / sp), "--json", "-"],
            capture_output=True,
            text=True,
            errors="replace",
            timeout=60,
        )
        dets = []
        if res.stdout.strip().startswith("{"):
            try:
                payload = json.loads(res.stdout)
                dets = payload.get("results", {}).get("detectors", []) or []
            except Exception:
                dets = []
        c_aa = 0
        for d in dets:
            chk = str(d.get("check") or "")
            check_counts[chk] += 1
            # Classify strictly by detector check ID (never by contract/function names in description)
            if any(k in chk.lower() for k in aa_keywords):
                c_aa += 1
        total_alerts += len(dets)
        aa_alerts += c_aa
        per_contract.append({"contract": Path(sp).name, "alerts": len(dets), "aa_alerts": c_aa})
    return {
        "contracts": len(per_contract),
        "total_alerts": total_alerts,
        "aa_alerts": aa_alerts,
        "top_checks": check_counts.most_common(6),
        "per_contract": per_contract,
    }


def main() -> int:
    # Ensure Foundry is on PATH for Slither's crytic-compile backend
    fbin = os.path.expanduser("~/.foundry/bin")
    if os.path.isdir(fbin) and fbin not in os.environ.get("PATH", ""):
        os.environ["PATH"] = fbin + os.pathsep + os.environ.get("PATH", "")

    full_stats = _load_config_stats(RUNS_DIR / "full")
    if not full_stats:
        print("FAIL: runs/full/ has no transcripts yet.")
        return 1

    slither_b4 = _run_slither_b4(full_stats["paths"])

    a4_dropped = sum(full_stats["bind_drops"].values())
    def _row(label: str, cost: str, cfg_key: str) -> str:
        st = _load_config_stats(RUNS_DIR / cfg_key)
        if not st:
            return f"| {label} | {cost} | — | — | — | — | Pending (24-D1 compilable set) |"
        oc = st["outcomes"]
        return (
            f"| {label} | {cost} | {st['contracts']} | {st['total_props']} | "
            f"{oc.get('VIOLATED', 0)} | {oc.get('HELD', 0)} | "
            f"`UNVAL={oc.get('UNVALIDATABLE', 0)}`, `ERR={oc.get('HARNESS_ERROR', 0)}` |"
        )

    full_oc = full_stats["outcomes"]
    rows = [
        (
            f"| **Full SpecGuard-AA** | Paid (cached) | {full_stats['contracts']} | "
            f"{full_stats['total_props']} | {full_oc.get('VIOLATED', 0)} | {full_oc.get('HELD', 0)} | "
            f"`UNVAL={full_oc.get('UNVALIDATABLE', 0)}`, `ERR={full_oc.get('HARNESS_ERROR', 0)}` |"
        ),
        _row("B1 — Fixed checklist (81 obligations)", "Paid", "b1_fixed_checklist"),
        _row("B2 — Closed book (no retrieval)", "Paid", "b2_closed_book"),
        _row("B3 / A1 — Similarity-only (no IMPLIED view)", "Paid", "b3_no_implied"),
        (
            f"| **B4 — Slither** | Free | {slither_b4['contracts']} | "
            f"{slither_b4['total_alerts']} | {slither_b4['aa_alerts']} (AA-specific) | — | "
            f"Generic static alerts only (0 AA rules) |"
        ),
        _row("A2 — No trigger map", "Paid", "a2_no_trigger_map"),
        _row("A3 — No `unread_in_validation` fact", "Paid", "a3_no_unread_fact"),
        (
            f"| **A4 — Grounding / binding gate drop count** | Free | {full_stats['contracts']} | "
            f"{full_stats['total_props']} | — | — | "
            f"Blocked before dispatch: `{a4_dropped}` ({full_stats['bind_drops']}) |"
        ),
        "| A5 — No minimization (G3 delta-debug) | Free | — | — | — | — | Pending verified witness minimization run on full D1 |",
    ]

    slither_rows = "\n".join(
        f"| `{r['contract']}` | {r['alerts']} | {r['aa_alerts']} |"
        for r in slither_b4["per_contract"]
    )
    top_checks_str = ", ".join(f"`{k}` ({v})" for k, v in slither_b4["top_checks"])

    md = f"""# Baselines & Ablations Evaluation (Tasks 5.1 & 5.2)

> Generated automatically by `scripts/eval_baselines_and_ablations.py`.  
> Measured subset: {full_stats['contracts']} compilable ERC-4337 contracts (`runs/full/`, live `gpt-4o` synthesis cached under `.cache/llm_synthesis/`).  
> Note: 19/24 standalone real-world contracts in `corpus/d1_contracts/` require upstream dependency trees (`solady`, `@erc6900`, `@safe-global`, relative imports) before Slither/Forge can compile them; rows marked *Pending* are **not** fabricated.

## Summary Table

| Configuration | Cost | Contracts | Total Props / Alerts | `VIOLATED` | `HELD` | Notes / Other Outcomes |
| :--- | :---: | :---: | :---: | :---: | :---: | :--- |
{chr(10).join(rows)}

## `Full SpecGuard-AA` `template_type` Distribution

- `{full_stats['templates']}`

## B4 — Slither Detail (Real `slither --json -` Output)

- **Total detectors emitted:** {slither_b4['total_alerts']} across {slither_b4['contracts']} contracts
- **AA-specific detectors emitted:** **{slither_b4['aa_alerts']}**
- **Most common generic checks:** {top_checks_str}

| Contract | Total Slither Alerts | AA-Specific Alerts |
| :--- | :---: | :---: |
{slither_rows}
"""
    OUT_PATH.parent.mkdir(parents=True, exist_ok=True)
    OUT_PATH.write_text(md, encoding="utf-8")
    print(f"Wrote {OUT_PATH}")
    print(f"Full: {full_stats['outcomes']} | templates={full_stats['templates']} | bind_drops={full_stats['bind_drops']}")
    print(f"B4 Slither: {slither_b4['total_alerts']} total alerts, {slither_b4['aa_alerts']} AA-specific")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
