# SPDX-License-Identifier: MIT
"""
Generate benchmark/stage2_retrieval/RETRIEVAL_EVAL_RESULTS.md directly from corpus/*.json (Task 1.5).
Every number in the generated markdown document is computed directly from the committed corpus files.
"""

from __future__ import annotations

import collections
import json
from pathlib import Path

ROOT_DIR = Path(__file__).resolve().parent.parent
CORPUS_DIR = ROOT_DIR / "corpus"
OUTPUT_PATH = ROOT_DIR / "benchmark" / "stage2_retrieval" / "RETRIEVAL_EVAL_RESULTS.md"


def _classify_audit_source(chunk: dict) -> str:
    url = (chunk.get("source_url") or "").lower()
    if "pashov" in url:
        return "Pashov Audit Group"
    if "code-423n4" in url or "c4" in url:
        return "Code4rena"
    if "sherlock" in url:
        return "Sherlock"
    return "Other Audit"


def main() -> None:
    audit_chunks = json.loads((CORPUS_DIR / "audit_knowledge.json").read_text(encoding="utf-8"))
    erc4337_chunks = json.loads((CORPUS_DIR / "erc4337.json").read_text(encoding="utf-8"))
    erc7562_chunks = json.loads((CORPUS_DIR / "erc7562.json").read_text(encoding="utf-8"))

    spec_chunks = erc4337_chunks + erc7562_chunks
    all_chunks = audit_chunks + spec_chunks
    total = len(all_chunks)

    src_counts = collections.Counter(_classify_audit_source(c) for c in audit_chunks)
    kind_counts = collections.Counter(c.get("kind", "unknown") for c in audit_chunks)
    unique_repos = len({
        c.get("source_url", "").split("/blob/")[0]
        for c in audit_chunks
        if c.get("source_url")
    })

    # Version scoping counts across ALL chunks
    explicitly_scoped = sum(1 for c in all_chunks if not c.get("version_uncertain", True))
    uncertain_total = sum(1 for c in all_chunks if c.get("version_uncertain", True))
    audit_scoped = sum(1 for c in audit_chunks if not c.get("version_uncertain", True))
    audit_uncertain = sum(1 for c in audit_chunks if c.get("version_uncertain", True))
    spec_scoped = sum(1 for c in spec_chunks if not c.get("version_uncertain", True))
    spec_uncertain = sum(1 for c in spec_chunks if c.get("version_uncertain", True))

    # Obligation linking coverage across ALL chunks
    linked_chunks = sum(1 for c in all_chunks if c.get("obligation_ids"))
    ob_counter: collections.Counter[str] = collections.Counter()
    for c in all_chunks:
        for oid in c.get("obligation_ids", []):
            ob_counter[oid] += 1
    total_links = sum(ob_counter.values())
    covered_obs = len(ob_counter)
    top_ob, top_ob_count = ob_counter.most_common(1)[0] if ob_counter else ("none", 0)
    top_ob_share = (top_ob_count / total_links * 100.0) if total_links else 0.0

    # Family coverage
    family_counts: collections.Counter[str] = collections.Counter()
    for oid, cnt in ob_counter.items():
        fam = oid.split("-", 1)[0]
        family_counts[fam] += cnt

    def pct(n: int) -> str:
        return f"{(n / total * 100.0) if total else 0.0:.1f}%"

    scoped_pct = (explicitly_scoped / total * 100.0) if total else 0.0
    env_role = (
        "soft prior (scoped fraction < 20%; not a hard exclusionary filter)"
        if scoped_pct < 20.0
        else "hard environment filter"
    )

    family_rows = "\n".join(
        f"| `{fam}` | {len([o for o in ob_counter if o.startswith(fam + '-')])} | {cnt} |"
        for fam, cnt in sorted(family_counts.items())
    )

    md = f"""# SpecGuard-AA Stage 2 Retrieval & Applicability Corpus Statistics

> Generated automatically by `scripts/compute_retrieval_stats.py` directly from `corpus/*.json`.

**Corpus Size**: {total:,} chunks ({len(audit_chunks):,} audit chunks + {len(spec_chunks)} canonical specification chunks)  
**Unique Audit Sources (by repo URL prefix)**: {unique_repos}  
**Environment View Status**: {env_role}

---

## Corpus Breakdown

| Metric Dimension | Category | Count | Share (%) |
|---|---|---|---|
| **Total Chunks** | Indexed Context Units | {total:,} | 100.0% |
| **Source Type** | Pashov Audit Group | {src_counts.get('Pashov Audit Group', 0):,} | {pct(src_counts.get('Pashov Audit Group', 0))} |
| | Code4rena | {src_counts.get('Code4rena', 0):,} | {pct(src_counts.get('Code4rena', 0))} |
| | Sherlock | {src_counts.get('Sherlock', 0):,} | {pct(src_counts.get('Sherlock', 0))} |
| | Other Audit | {src_counts.get('Other Audit', 0):,} | {pct(src_counts.get('Other Audit', 0))} |
| | ERC-4337 Specification (`erc4337.json`) | {len(erc4337_chunks)} | {pct(len(erc4337_chunks))} |
| | ERC-7562 Specification (`erc7562.json`) | {len(erc7562_chunks)} | {pct(len(erc7562_chunks))} |
| **Audit Section Kind** | Description (`description`) | {kind_counts.get('description', 0):,} | {pct(kind_counts.get('description', 0))} |
| | Recommendation (`recommendation`) | {kind_counts.get('recommendation', 0):,} | {pct(kind_counts.get('recommendation', 0))} |
| | Canonical Standards (spec files) | {len(spec_chunks)} | {pct(len(spec_chunks))} |
| **Version Scope (All)** | Explicitly Scoped (`version_uncertain=false`) | {explicitly_scoped:,} | {pct(explicitly_scoped)} |
| | Uncertain (`version_uncertain=true`) | {uncertain_total:,} | {pct(uncertain_total)} |
| **Version Scope (Audit)** | Scoped / Uncertain | {audit_scoped:,} / {audit_uncertain:,} | {pct(audit_scoped)} / {pct(audit_uncertain)} |
| **Version Scope (Specs)** | Scoped / Uncertain | {spec_scoped} / {spec_uncertain} | {pct(spec_scoped)} / {pct(spec_uncertain)} |

---

## Obligation Linking Coverage

| Metric | Value |
|---|---|
| Chunks with >= 1 linked obligation ID | {linked_chunks:,} / {total:,} ({pct(linked_chunks)}) |
| Unique obligations covered | {covered_obs} |
| Total obligation-chunk links | {total_links:,} |
| Most concentrated obligation | `{top_ob}` ({top_ob_count} links, {top_ob_share:.1f}% of all links) |

### Coverage by Obligation Family

| Family | Covered Obligations | Total Links |
|---|---|---|
{family_rows}

---

## Version Scoping Assessment (Honest Finding)

Only **{explicitly_scoped} of {total:,} chunks ({scoped_pct:.1f}%)** carry definitive EntryPoint version signals (explicit version strings, distinct v0.6/v0.7 field names, `paymasterAndData` prefixes, or `initCode`/`factoryData` clues), while **{uncertain_total:,} chunks ({pct(uncertain_total)})** remain indeterminate. Because the scoped fraction is well below 20%, the **environment view is treated as a soft prior rather than a hard exclusionary filter**.
"""
    OUTPUT_PATH.write_text(md, encoding="utf-8")
    print(f"Total chunks: {total} (audit={len(audit_chunks)}, erc4337={len(erc4337_chunks)}, erc7562={len(erc7562_chunks)})")
    print(f"Version scoped: {explicitly_scoped}/{total} ({scoped_pct:.1f}%), uncertain: {uncertain_total}/{total} ({pct(uncertain_total)})")
    print(f"Linked chunks: {linked_chunks}/{total} ({pct(linked_chunks)}), obligations covered: {covered_obs}, total links: {total_links}")
    print(f"Max concentration: {top_ob} = {top_ob_count} ({top_ob_share:.1f}%)")
    print(f"Wrote {OUTPUT_PATH}")


if __name__ == "__main__":
    main()
