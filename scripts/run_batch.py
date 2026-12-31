# SPDX-License-Identifier: MIT
"""
Resumable Batch Runner & Dry-Run Cost Estimator for SpecGuard-AA (Tasks 3.2 & 3.5).

Processes at most `--batch-size` (default 5) unrun contracts per invocation (Rule 0.4).
Writes one JSON transcript per contract under `runs/<config>/<contract>.json`.
Skips any contract whose transcript already exists unless `--force` is passed.

With `--dry-run`, runs fact extraction + retrieval + prompt assembly WITHOUT
sending any LLM request, reporting calls/contract, input tokens/call, and
projected totals for 24 contracts across paid configurations (Task 3.5).
"""

from __future__ import annotations

import argparse
import json
import os
import sys
import time
from pathlib import Path
from typing import Any, Dict, List

ROOT_DIR = Path(__file__).resolve().parent.parent
if str(ROOT_DIR) not in sys.path:
    sys.path.insert(0, str(ROOT_DIR))

try:
    from dotenv import load_dotenv
    load_dotenv(ROOT_DIR / ".env")
except Exception:
    pass

# Ensure Foundry binaries are visible when available locally
_foundry_bin = os.path.expanduser("~/.foundry/bin")
if os.path.isdir(_foundry_bin) and _foundry_bin not in os.environ.get("PATH", ""):
    os.environ["PATH"] = _foundry_bin + os.pathsep + os.environ.get("PATH", "")

from specguard.backends.dispatcher import BackendDispatcher
from specguard.binding.binder import NormalizerAndBinder
from specguard.extractor import extract_facts
from specguard.models import Outcome
from specguard.retrieval.corpus import load_corpus
from specguard.retrieval.query_builder import build_queries
from specguard.retrieval.retriever import HybridRetriever
from specguard.synthesis.few_shot_examples import format_disjoint_few_shots
from specguard.synthesis.synthesizer import (
    PREDICATE_GRAMMAR_TEXT,
    PROMPT_TEMPLATE,
    PropertySynthesizer,
)


def _estimate_tokens(text: str) -> tuple[int, str]:
    """Count input tokens with tiktoken if installed, else honest chars/4 estimate."""
    try:
        import tiktoken  # type: ignore
        enc = tiktoken.get_encoding("cl100k_base")
        return len(enc.encode(text)), "tiktoken:cl100k_base"
    except Exception:
        return max(1, (len(text) + 3) // 4), "estimate:chars/4"


def _build_dry_run_prompts(facts, retrieved_chunks, obligation_entries: List[Dict[str, str]]) -> List[str]:
    facts_payload = {
        "contract_name": facts.contract_name,
        "roles": [r.value for r in facts.roles],
        "mechanisms": [m.tag for m in facts.mechanism_tags],
        "state_variables": [
            {"name": sv.name, "type": sv.type_str, "role_tag": sv.role_tag}
            for sv in facts.state_variables
        ],
        "functions": [
            {"name": fn.name, "state_vars_read": fn.state_variables_read}
            for fn in facts.functions
        ],
        "data_flows": [
            {
                "function": df.function_name,
                "reads": df.state_vars_read,
                "unread_in_validation": getattr(df, "unread_in_validation", []),
            }
            for df in facts.data_flows
        ],
    }
    evidence_payload = [
        {"id": c.id, "topic": c.topic, "text": c.text[:400], "authority": c.authority}
        for c in retrieved_chunks[:5]
    ]
    few_shot_section = format_disjoint_few_shots()
    prompts: List[str] = []
    for ob in obligation_entries:
        prompts.append(
            PROMPT_TEMPLATE.format(
                obligation_id=ob["id"],
                obligation_statement=ob.get("statement", ob["id"]),
                facts_json=json.dumps(facts_payload, indent=2),
                evidence_json=json.dumps(evidence_payload, indent=2),
                grammar_text=PREDICATE_GRAMMAR_TEXT,
                few_shot_section=few_shot_section,
            )
        )
    return prompts


def _load_obligation_entries_for_contract(corpus_dir: Path, linked_obs: set[str]) -> List[Dict[str, str]]:
    """Return unique obligation entries triggered by retrieved chunks (fallback: single default)."""
    if not linked_obs:
        return [{"id": "OBL-AA-001", "statement": "An authorized signature must authenticate the user operation."}]
    return [{"id": oid, "statement": f"Normative obligation {oid}"} for oid in sorted(linked_obs)]


def _run_dry_run(contracts: List[str], config: str, corpus_dir: Path, out_dir: Path) -> int:
    corpus = load_corpus(str(corpus_dir))
    retriever = HybridRetriever(corpus)

    per_contract = []
    tokenizer_kind = "estimate:chars/4"
    print(f"[DRY-RUN] Config={config} | Contracts={len(contracts)} (zero LLM calls sent)")
    for path in contracts:
        t0 = time.time()
        facts = extract_facts(path)
        queries = build_queries(facts)
        retrieved = retriever.retrieve_all_for_contract(queries, facts)
        linked_obs = {oid for c in retrieved for oid in c.obligation_ids}
        entries = _load_obligation_entries_for_contract(corpus_dir, linked_obs)
        prompts = _build_dry_run_prompts(facts, retrieved, entries)
        toks = []
        for p in prompts:
            t_cnt, tokenizer_kind = _estimate_tokens(p)
            toks.append(t_cnt)
        total_toks = sum(toks)
        avg_toks = total_toks / len(toks) if toks else 0.0
        elapsed = round(time.time() - t0, 3)

        rec = {
            "contract": facts.contract_name,
            "path": path,
            "retrieved_chunks": len(retrieved),
            "calls_per_contract": len(prompts),
            "input_tokens_total": total_toks,
            "input_tokens_per_call_avg": round(avg_toks, 1),
            "tokenizer": tokenizer_kind,
            "wall_clock_s": elapsed,
        }
        per_contract.append(rec)
        print(
            f"  - {facts.contract_name}: chunks={len(retrieved)}, "
            f"calls={len(prompts)}, avg_input_tokens/call={avg_toks:.1f}, "
            f"total_input_tokens={total_toks:,} ({tokenizer_kind})"
        )

    avg_calls = sum(r["calls_per_contract"] for r in per_contract) / len(per_contract) if per_contract else 0
    avg_tok_total = sum(r["input_tokens_total"] for r in per_contract) / len(per_contract) if per_contract else 0
    projected_24_calls = round(avg_calls * 24)
    projected_24_tokens = round(avg_tok_total * 24)
    # Paid configs from Part 5: full (4.1), B1 fixed checklist, B2 closed book, B3/A1 similarity-only,
    # A2 no trigger map, A3 no unread_in_validation = 6 paid configs.
    summary = {
        "config": config,
        "tokenizer": tokenizer_kind,
        "contracts_measured": per_contract,
        "avg_calls_per_contract": round(avg_calls, 1),
        "avg_input_tokens_per_contract": round(avg_tok_total, 1),
        "projected_24_d1_calls": projected_24_calls,
        "projected_24_d1_input_tokens": projected_24_tokens,
        "note": (
            "Multiply projected_24_d1_input_tokens by the number of paid configurations "
            "that change retrieval (full, B1, B2, B3/A1, A2, A3)."
        ),
    }
    print(f"\n[DRY-RUN PROJECTION FOR 24 D1 CONTRACTS]")
    print(f"  Avg calls/contract         : {avg_calls:.1f}")
    print(f"  Avg input tokens/contract  : {avg_tok_total:,.1f}")
    print(f"  Projected 24-contract calls: {projected_24_calls:,}")
    print(f"  Projected 24-contract input tokens: {projected_24_tokens:,}")

    out_path = out_dir / config / "dry_run_cost_estimate.json"
    out_path.parent.mkdir(parents=True, exist_ok=True)
    out_path.write_text(json.dumps(summary, indent=2), encoding="utf-8")
    print(f"  Saved {out_path}")
    return 0


def _load_inventory_statements() -> Dict[str, str]:
    """Parse real obligation ID -> statement pairs from corpus/obligation_inventory.md."""
    inv_path = ROOT_DIR / "corpus" / "obligation_inventory.md"
    if not inv_path.exists():
        return {}
    import re
    txt = inv_path.read_text(encoding="utf-8")
    out: Dict[str, str] = {}
    for oid, stmt in re.findall(r"\|\s*`([A-Z]+-\d+)`\s*\|\s*([^|\n]+)\|", txt):
        if oid not in out:
            out[oid] = stmt.strip()
    return out


def _select_obligations_for_contract(
    retrieved_chunks, inv_statements: Dict[str, str], max_obligations: int = 5
) -> List[Dict[str, str]]:
    """Select up to max_obligations distinct-family obligations linked in retrieved chunks."""
    # Prefer families with backend reachability and bundle/policy relevance
    priority_fams = ["ORD", "PAY", "SES", "DIG", "SIG", "OP", "STO", "AUTH", "MOD"]
    by_fam: Dict[str, List[str]] = {}
    for c in retrieved_chunks:
        for oid in getattr(c, "obligation_ids", []) or []:
            fam = oid.split("-", 1)[0]
            by_fam.setdefault(fam, [])
            if oid not in by_fam[fam]:
                by_fam[fam].append(oid)

    picked: List[str] = []
    # First pass: one per family in priority order
    for fam in priority_fams + sorted(by_fam.keys()):
        if fam in by_fam and by_fam[fam]:
            cand = by_fam[fam][0]
            if cand not in picked:
                picked.append(cand)
        if len(picked) >= max_obligations:
            break
    if not picked:
        return [{"id": "OBL-AA-001", "statement": "An authorized signature must authenticate the user operation."}]
    return [
        {"id": oid, "statement": inv_statements.get(oid, f"Normative ERC-4337/ERC-7562 obligation {oid}.")}
        for oid in picked
    ]


def _run_contract(
    sol_path: str,
    retriever: HybridRetriever,
    synthesizer: PropertySynthesizer,
    binder: NormalizerAndBinder,
    dispatcher: BackendDispatcher,
    live: bool,
    inv_statements: Dict[str, str],
    max_obligations: int = 5,
) -> Dict[str, Any]:
    t0 = time.time()
    facts = extract_facts(sol_path)
    queries = build_queries(facts)
    retrieved = retriever.retrieve_all_for_contract(queries, facts)
    obligations = _select_obligations_for_contract(retrieved, inv_statements, max_obligations=max_obligations)

    entries_out: List[Dict[str, Any]] = []
    synthesis_errors: List[str] = []
    for ob in obligations:
        try:
            raw_props = synthesizer.synthesize(
                facts,
                retrieved,
                force_live=live,
                obligation_id=ob["id"],
                obligation_statement=ob["statement"],
            )
        except Exception as exc:
            synthesis_errors.append(f"{ob['id']}: {exc}")
            continue

        for p in raw_props:
            p_t0 = time.time()
            bound_res, reason = binder.process_with_reason(p, facts, retrieved)
            if not bound_res:
                entries_out.append(
                    {
                        "property_id": p.property_id,
                        "obligation_id": ob["id"],
                        "template_type": p.template_type.value,
                        "binding_status": reason,
                        "backend": None,
                        "outcome": Outcome.UNVALIDATABLE.value,
                        "artifact_path": None,
                        "wall_clock_s": round(time.time() - p_t0, 3),
                    }
                )
                continue

            norm_prop, binding = bound_res
            backends = dispatcher.dispatch_map.get(norm_prop.template_type, [dispatcher.fuzz_backend])
            backend_name = backends[0].__class__.__name__ if backends else "Dispatcher"
            res = dispatcher.validate_property(norm_prop, binding, facts)
            entries_out.append(
                {
                    "property_id": norm_prop.property_id,
                    "obligation_id": ob["id"],
                    "template_type": norm_prop.template_type.value,
                    "binding_status": binding.status.value,
                    "backend": res.backend or backend_name,
                    "outcome": res.outcome.value,
                    "artifact_path": res.raw_artifact_path,
                    "error_message": res.error_message,
                    "wall_clock_s": round(time.time() - p_t0, 3),
                }
            )

    return {
        "contract_name": facts.contract_name,
        "source_path": sol_path,
        "protocol_version": facts.protocol_version.value,
        "roles": [r.value for r in facts.roles],
        "mechanisms": [m.tag for m in facts.mechanism_tags],
        "retrieved_chunk_count": len(retrieved),
        "obligations_queried": [ob["id"] for ob in obligations],
        "synthesis_error": "; ".join(synthesis_errors) if synthesis_errors else None,
        "properties": entries_out,
        "wall_clock_s": round(time.time() - t0, 3),
    }


def main() -> int:
    parser = argparse.ArgumentParser(description="Resumable batch driver for SpecGuard-AA (Tasks 3.2 & 3.5).")
    parser.add_argument("--contracts", nargs="+", required=True, help="Solidity contract paths to process.")
    parser.add_argument("--config", default="full", help="Configuration name (transcripts stored under runs/<config>/).")
    parser.add_argument("--batch-size", type=int, default=5, help="Max unrun contracts processed per invocation (default 5).")
    parser.add_argument("--live", action="store_true", help="Enable live LLM API calls (rule 0.3: run once per config).")
    parser.add_argument("--no-live", action="store_true", help="Cache-only mode (default).")
    parser.add_argument("--force", action="store_true", help="Re-run even if transcript already exists.")
    parser.add_argument("--dry-run", action="store_true", help="Estimate calls & input tokens without calling any LLM.")
    parser.add_argument("--max-obligations", type=int, default=5, help="Max distinct-family obligations synthesized per contract (default 5).")
    parser.add_argument("--corpus-dir", default="corpus")
    parser.add_argument("--out-dir", default="runs")
    args = parser.parse_args()

    live = bool(args.live and not args.no_live)
    corpus_dir = ROOT_DIR / args.corpus_dir
    out_dir = ROOT_DIR / args.out_dir

    if args.dry_run:
        return _run_dry_run(args.contracts, args.config, corpus_dir, out_dir)

    config_dir = out_dir / args.config
    config_dir.mkdir(parents=True, exist_ok=True)

    corpus = load_corpus(str(corpus_dir))
    retriever = HybridRetriever(corpus)
    synthesizer = PropertySynthesizer(live=live)
    binder = NormalizerAndBinder()
    dispatcher = BackendDispatcher()
    inv_statements = _load_inventory_statements()

    skipped = 0
    processed = 0
    type_counts: Dict[str, int] = {}
    outcome_counts: Dict[str, int] = {}

    for sol_path in args.contracts:
        stem = Path(sol_path).stem
        transcript_path = config_dir / f"{stem}.json"
        if transcript_path.exists() and not args.force:
            print(f"[SKIP] {sol_path} (transcript exists: {transcript_path})")
            skipped += 1
            continue
        if processed >= args.batch_size:
            print(f"[STOP] Reached batch limit ({args.batch_size}). Re-run to continue.")
            break

        print(f"[RUN]  {sol_path} (config={args.config}, live={live})")
        transcript = _run_contract(
            sol_path,
            retriever,
            synthesizer,
            binder,
            dispatcher,
            live=live,
            inv_statements=inv_statements,
            max_obligations=args.max_obligations,
        )
        transcript["config"] = args.config
        transcript_path.write_text(json.dumps(transcript, indent=2), encoding="utf-8")
        for pr in transcript["properties"]:
            tt = pr.get("template_type", "UNKNOWN")
            oc = pr.get("outcome", "UNKNOWN")
            type_counts[tt] = type_counts.get(tt, 0) + 1
            outcome_counts[oc] = outcome_counts.get(oc, 0) + 1
        print(
            f"[DONE] {transcript_path} | obs={transcript.get('obligations_queried')} "
            f"| props={len(transcript['properties'])} "
            f"| err={transcript['synthesis_error']} | t={transcript['wall_clock_s']}s"
        )
        processed += 1

    print(f"\nBatch summary: processed={processed}, skipped={skipped}, config={args.config}")
    print(f"template_type distribution: {type_counts}")
    print(f"outcome distribution      : {outcome_counts}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
