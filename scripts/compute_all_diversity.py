# SPDX-License-Identifier: MIT
"""
Compute Obligation Diversity Metrics (Step D3 / Tasks 1.4 & 1.6).

Measures average pairwise Jaccard distance over applicable obligation sets:
  distance(A, B) = 1 - (|App(A) ∩ App(B)| / |App(A) ∪ App(B)|)
Where App(c) = applicable_enforced(c) ∪ applicable_absent(c).

STRICT SEPARATION (Task 1.4):
  `unclear` cells are NEVER folded into `not_applicable`. Each domain reports
  Not-Applicable %, Unclear %, and Applicable % separately, alongside inventory-to-contract ratio.
"""

from __future__ import annotations

import itertools
import json
from pathlib import Path

ROOT_DIR = Path(__file__).resolve().parent.parent


def compute_domain_stats(labels_path: Path, id_key: str) -> dict:
    data = json.loads(labels_path.read_text(encoding="utf-8"))
    app_sets: dict[str, set[str]] = {}
    obs: set[str] = set()
    enforced = 0
    absent = 0
    not_app = 0
    unclear = 0

    for c in data["contracts"]:
        cid = c.get(id_key) or c.get("file") or c.get("id")
        app: set[str] = set()
        for oid, ldata in c.get("labels", {}).items():
            obs.add(oid)
            lbl = ldata.get("label")
            if lbl == "applicable_enforced":
                enforced += 1
                app.add(oid)
            elif lbl == "applicable_absent":
                absent += 1
                app.add(oid)
            elif lbl == "not_applicable":
                not_app += 1
            elif lbl == "unclear":
                unclear += 1
        app_sets[cid] = app

    pairs = list(itertools.combinations(app_sets.keys(), 2))
    distances = []
    for c1, c2 in pairs:
        s1, s2 = app_sets[c1], app_sets[c2]
        union = len(s1 | s2)
        inter = len(s1 & s2)
        distances.append(1.0 - (inter / union) if union > 0 else 0.0)
    delta = sum(distances) / len(distances) if distances else 0.0
    total = enforced + absent + not_app + unclear

    return {
        "contracts": len(app_sets),
        "obligations": len(obs),
        "ratio": len(obs) / len(app_sets) if app_sets else 0.0,
        "pairs": len(pairs),
        "delta": delta,
        "enforced": enforced,
        "absent": absent,
        "applicable": enforced + absent,
        "not_applicable": not_app,
        "unclear": unclear,
        "total": total,
        "na_pct": (not_app / total * 100.0) if total else 0.0,
        "unclear_pct": (unclear / total * 100.0) if total else 0.0,
    }


def main() -> None:
    aa = compute_domain_stats(ROOT_DIR / "corpus" / "phase_d" / "d1_labels_ALL.json", "id")
    v4626 = compute_domain_stats(ROOT_DIR / "corpus" / "phase_d" / "d3_erc4626_labels.json", "file")
    e20 = compute_domain_stats(ROOT_DIR / "corpus" / "phase_d" / "d3_erc20_labels.json", "file")

    print("=" * 88)
    print("STEP D3: OBLIGATION DIVERSITY METRICS (UNION-OVER-MECHANISMS, UNCLEAR SEPARATED)")
    print("=" * 88)
    for name, s in [("Account Abstraction (AA)", aa), ("ERC-4626 Vaults", v4626), ("ERC-20 Tokens", e20)]:
        print(
            f"{name:<25} | ob/c={s['obligations']:2d}/{s['contracts']:2d} ({s['ratio']:.1f}) "
            f"| delta={s['delta']:.4f} | NA={s['na_pct']:.1f}% ({s['not_applicable']}/{s['total']}) "
            f"| unclear={s['unclear_pct']:.1f}% ({s['unclear']}/{s['total']})"
        )
    print("=" * 88)
    print(f"Ratio delta_AA / delta_ERC4626 = {aa['delta'] / v4626['delta']:.2f}x")
    print(f"Ratio delta_AA / delta_ERC20   = {aa['delta'] / e20['delta']:.2f}x")

    report_md = f"""# Obligation Diversity Evaluation Results (Step D3)

> Generated automatically by `scripts/compute_all_diversity.py`.
> `unclear` cells are reported separately and NEVER folded into `not_applicable`.

## Metric & Construction Rule
Measures the average pairwise Jaccard distance over applicable obligation sets:
$$\\text{{distance}}(A, B) = 1 - \\frac{{|App(A) \\cap App(B)|}}{{|App(A) \\cup App(B)|}}$$

Where $App(c) = \\text{{applicable\\_enforced}}(c) \\cup \\text{{applicable\\_absent}}(c)$.

All three domains are constructed under the same **union-over-mechanisms rule**:
the inventory is the union of obligations across mechanisms occurring in the domain population rather than mandatory interface methods alone.

## Summary Table

| Domain | Inventory / Contracts (Ratio) | Pairs | Mean Jaccard Distance ($\\delta$) | Ratio vs AA | Not-Applicable (`not_applicable`) | Unclear (`unclear`) |
| :--- | :--- | :--- | :--- | :--- | :--- | :--- |
| **Account Abstraction (AA)** | **{aa['obligations']} / {aa['contracts']} ({aa['ratio']:.1f})** | **{aa['pairs']}** | **{aa['delta']:.4f}** | **1.00x (Baseline)** | **{aa['na_pct']:.1f}%** ({aa['not_applicable']}/{aa['total']}) | **{aa['unclear_pct']:.1f}%** ({aa['unclear']}/{aa['total']}) |
| **ERC-4626 Vaults** | {v4626['obligations']} / {v4626['contracts']} ({v4626['ratio']:.1f}) | {v4626['pairs']} | **{v4626['delta']:.4f}** | **{aa['delta']/v4626['delta']:.2f}x lower** | **{v4626['na_pct']:.1f}%** ({v4626['not_applicable']}/{v4626['total']}) | **{v4626['unclear_pct']:.1f}%** ({v4626['unclear']}/{v4626['total']}) |
| **ERC-20 Tokens** | {e20['obligations']} / {e20['contracts']} ({e20['ratio']:.1f}) | {e20['pairs']} | **{e20['delta']:.4f}** | **{aa['delta']/e20['delta']:.2f}x lower** | **{e20['na_pct']:.1f}%** ({e20['not_applicable']}/{e20['total']}) | **{e20['unclear_pct']:.1f}%** ({e20['unclear']}/{e20['total']}) |

## Findings
1. **Account Abstraction ($\\delta = {aa['delta']:.4f}$, NA = {aa['na_pct']:.1f}%, unclear = {aa['unclear_pct']:.1f}%)**: Smart accounts, paymasters, and modular plugins combine heterogeneous mechanisms (session keys, passkeys, webauthn, oracle paymasters, social recovery, multi-owner validation). The {aa['unclear']} `unclear` cells represent the resolution boundary of source-level analysis and are excluded from both $App(c)$ and `not_applicable`.
2. **ERC-4626 Vaults ($\\delta = {v4626['delta']:.4f}$, NA = {v4626['na_pct']:.1f}%, unclear = {v4626['unclear_pct']:.1f}%)**: Rebuilt under the union-over-mechanisms rule across 10 vault architectures (fees, emergency shutdown, async queues, oracle valuation, rebasing underlyings, FOT delta accounting, flash loans, maturity invariants).
3. **ERC-20 Tokens ($\\delta = {e20['delta']:.4f}$, NA = {e20['na_pct']:.1f}%, unclear = {e20['unclear_pct']:.1f}%)**: Rebuilt under the union-over-mechanisms rule at construction parity ({e20['ratio']:.1f} vs AA's {aa['ratio']:.1f} obligations/contract) across 8 tokens, keeping all {e20['unclear']} `unclear` cells separate from `not_applicable`.

## Interpretation
Across all three domains, $\\delta$ tracks the `not_applicable` fraction. Applicable sets vary enough between contracts that a single fixed checklist either over-reports or under-reports on most of them.
"""
    out = ROOT_DIR / "benchmark" / "stage3_synthesis" / "DIVERSITY_EVAL_RESULTS.md"
    out.write_text(report_md, encoding="utf-8")
    print(f"\nSaved {out}")


if __name__ == "__main__":
    main()
