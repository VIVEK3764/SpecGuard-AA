#!/usr/bin/env python3
"""
Rebuild corpus/phase_d/d2_ground_truth_verified.json from two committed sources:

  1. corpus/phase_d/d2_ground_truth.json   (72 entries, obligation mappings, tiers)
  2. the 24 audit-batch entries recovered from the Phase D mining transcript

Full 40-character commit hashes and parent (vulnerable) commits are resolved from
d2_commits.json, the git-log mining output over the four target repositories.

This script does NOT contact the network and does NOT inspect any repository.
Pair verification fields are left as "unverified_pending_repo_check" and are
filled in by verify_d2_pairs.py, which needs the clones.

Usage:
    python3 build_d2_verified.py --base <d2_ground_truth.json> \
                                 --commits <d2_commits.json> \
                                 --out <d2_ground_truth_verified.json>
"""

import argparse
import json
import os
import sys
from collections import Counter

REPO_BY_PROJECT = {
    "ZeroDev Kernel": "kernel-v3",
    "Alchemy": "modular-account",
    "SoulWallet": "soul-wallet-contract",
    "Pimlico": "erc20-paymaster",
}

ID_PREFIX_BY_REPO = {
    "kernel-v3": "COMMIT-KERNEL-V",
    "modular-account": "COMMIT-MODULAR-",
    "soul-wallet-contract": "COMMIT-SOULWALL",
    "erc20-paymaster": "COMMIT-ERC20PAY",
}

# (project, short_fixed_commit, obligation_id, mechanism, mapping_rationale)
# Recovered verbatim from the Phase D second-pass mining transcript.
AUDIT_BATCH = [
    ("ZeroDev Kernel", "8b3e9f22", "MOD-004", "fallback_handler",
     "ERC-2771 sender forwarding on the fallback handler; same class as Ambire M-01"),
    ("ZeroDev Kernel", "58db8e0d", "DIG-001", "local_digest",
     "chain-agnostic userOp hash handling; the mechanism behind the DIG-001 label on Kernel in D1"),
    ("ZeroDev Kernel", "8504a5fa", "SIG-003", "erc1271_handler",
     "ERC-1271 signature replayable across accounts"),
    ("ZeroDev Kernel", "47c5c91e", "DIG-007", "local_digest",
     "two distinct messages producing the same hash"),
    ("ZeroDev Kernel", "4a82d118", "DIG-007", "local_digest",
     "EIP-712 typehash correctness for individual hashes"),
    ("ZeroDev Kernel", "5695f190", "MOD-006", "module_installation",
     "setRoot with a zero validation id left no authorisation path"),
    ("ZeroDev Kernel", "ec304991", "OP-070", "transient_storage_use",
     "transient storage slot mapping for hooks; OP-070 treats transient storage as persistent "
     "for the storage rules"),
    ("ZeroDev Kernel", "8e426bc8", "SIG-005", "erc1271_handler",
     "ERC-6492 counterfactual signature handling"),
    ("ZeroDev Kernel", "130d258f", "STO-031", "factory_role",
     "factory staking, required for initCode storage access"),
    ("Alchemy", "28c7bf1c", "ORD-003", "module_installation",
     "state not cached before validation/execution steps; a validation-ordering defect. "
     "Spearbit-98 and Quantstamp-8."),
    ("Alchemy", "2a22fbc1", "SES-006", "delegated_key_set",
     "runtime deny pre-hook added for the session key plugin. Quantstamp-6."),
    ("Alchemy", "fead83db", "SES-001", "delegated_key_set",
     "session key initial permissions. Spearbit-82."),
    ("Alchemy", "3c1b5b60", "SES-002", "delegated_key_set",
     "pre-exec hook did not revert when the function id did not match. Spearbit-83, Quantstamp-12."),
    ("Alchemy", "9ea51127", "SIG-001", "local_digest",
     "UO validation must revert on non-signature errors and return SIG_VALIDATION_FAILED only "
     "on mismatch. Spearbit-107, Quantstamp-22."),
    ("Alchemy", "3e8944fc", "MOD-003", "module_installation",
     "post-only hook flag set incorrectly. Spearbit-99."),
    ("Alchemy", "cbf6539b", "SIG-002", "local_digest",
     "module signature length checks"),
    ("Alchemy", "b74a497d", "DIG-008", "local_digest",
     "deferred validation install encoding"),
    ("Alchemy", "6d9926d9", "MOD-002", "module_installation",
     "hooks length not checked in installValidation"),
    ("Alchemy", "86216513", "MOD-005", "module_installation",
     "validation function ids in the session key plugin"),
    ("Alchemy", "5d2f7393", "SES-002", "delegated_key_set",
     "AllowlistModule selector wildcard case"),
    ("SoulWallet", "c0df415b", "MOD-003", "module_installation",
     "team-labelled security issue in Plugin.guardHookData"),
    ("SoulWallet", "37129fab", "SES-005", "social_recovery",
     "guardian logic defect in social recovery"),
    ("SoulWallet", "3c2b40cf", "PAY-003", "paymaster_role",
     "empty paymaster handling"),
    ("SoulWallet", "7387df82", "SES-007", "delegated_key_set",
     "batch call with value not handled per element"),
]

AUDIT_FIRM_MARKERS = [
    ("spearbit", "Spearbit"),
    ("quantstamp", "Quantstamp"),
    ("quanstamp", "Quantstamp"),
    ("chainlight", "ChainLight"),
    ("cl alchemy", "ChainLight"),
    ("tob-", "Trail of Bits"),
]

D1_FILES = {
    "modular-account": [
        "src/account/ModularAccountBase.sol",
        "src/account/ModularAccount.sol",
    ],
    "kernel-v3": [
        "src/Kernel.sol",
        "src/Kernel7702.sol",
        "src/KernelFactory.sol",
        "src/core/ValidationManager.sol",
        "src/core/ModuleManager.sol",
        "src/core/HookManager.sol",
        "src/lib/Lib4337.sol",
        "src/lib/ERC1271.sol",
    ],
    "soul-wallet-contract": ["contracts/SoulWallet.sol"],
    "erc20-paymaster": [
        "src/ERC20PaymasterV07.sol",
        "src/base/BaseERC20Paymaster.sol",
    ],
}


def load_json(path):
    with open(path, "r", encoding="utf-8") as handle:
        return json.load(handle)


def as_list(blob):
    if isinstance(blob, list):
        return blob
    if isinstance(blob, dict):
        if "findings" in blob and isinstance(blob["findings"], list):
            return blob["findings"]
        return list(blob.values())
    raise ValueError("unrecognised JSON shape")


def index_commits(commits):
    by_short = {}
    for row in commits:
        full = row.get("fixed_commit") or ""
        if len(full) < 8:
            continue
        by_short.setdefault(full[:8], []).append(row)
    return by_short


def resolve(short, repo, by_short):
    rows = by_short.get(short[:8], [])
    exact = [r for r in rows if r.get("repo") == repo]
    if len(exact) == 1:
        return exact[0], None
    if not rows:
        return None, f"no commit in d2_commits.json with prefix {short}"
    if len(exact) > 1:
        return None, f"prefix {short} is ambiguous within {repo} ({len(exact)} matches)"
    return None, f"prefix {short} found, but in {[r.get('repo') for r in rows]} not {repo}"


def audit_firm(subject):
    low = (subject or "").lower()
    for marker, firm in AUDIT_FIRM_MARKERS:
        if marker in low:
            return firm
    return "self-reported"


def build():
    parser = argparse.ArgumentParser()
    parser.add_argument("--base", required=True)
    parser.add_argument("--commits", required=True)
    parser.add_argument("--out", required=True)
    args = parser.parse_args()

    base = as_list(load_json(args.base))
    commits = as_list(load_json(args.commits))
    by_short = index_commits(commits)

    merged = []
    seen_ids = set()

    for entry in base:
        row = dict(entry)
        row.setdefault("source", "unknown")
        row["provenance"] = "d2_ground_truth.json (first-pass collection)"
        if row.get("evidence_tier") == 3 and "audit_firm" not in row:
            row["audit_firm"] = audit_firm(row.get("commit_subject", ""))
        elif row.get("evidence_tier") == 2 and "audit_firm" not in row:
            row["audit_firm"] = audit_firm(row.get("commit_subject", ""))
        elif row.get("evidence_tier") == 1:
            row["audit_firm"] = "Code4rena"
        merged.append(row)
        seen_ids.add(row["finding_id"])

    unresolved = []
    for project, short, obligation, mechanism, rationale in AUDIT_BATCH:
        repo = REPO_BY_PROJECT[project]
        hit, problem = resolve(short, repo, by_short)
        if hit is None:
            unresolved.append((project, short, obligation, problem))
            continue

        subject = hit.get("subject", "")
        firm = audit_firm(subject)
        tier = 2 if firm != "self-reported" else 3
        fid = f"{ID_PREFIX_BY_REPO[repo]}-{short[:7]}"
        if fid in seen_ids:
            unresolved.append((project, short, obligation, f"duplicate finding_id {fid}"))
            continue

        merged.append({
            "finding_id": fid,
            "project": project,
            "source": "named_audit_fix_commit" if tier == 2 else "self_reported_fix_commit",
            "evidence_tier": tier,
            "audit_firm": firm,
            "commit_subject": subject,
            "obligation_id": obligation,
            "in_scope": True,
            "mechanism": mechanism,
            "mapping_rationale": rationale,
            "target_repo": repo,
            "vulnerable_commit": hit.get("vulnerable_commit"),
            "fixed_commit": hit.get("fixed_commit"),
            "in_d1_set": True,
            "provenance": "second-pass audit-batch mining",
        })
        seen_ids.add(fid)

    for row in merged:
        row.setdefault("pair_verified", "unverified_pending_repo_check")
        row.setdefault("usable_as_pair", None)
        row.setdefault("touches_d1_contract", None)
        row.setdefault("source_files_changed", None)
        if row.get("fixed_commit") == "TODO":
            row["fixed_commit"] = None
            row["pair_verified"] = "no_fix_commit_identified"
            row["usable_as_pair"] = False
            row["pair_note"] = (
                "Contest snapshot. The fix landed in the upstream repository after the contest "
                "and the per-finding fix commit was not identified. Usable as a defect record, "
                "not as a before/after pair."
            )
        elif row.get("evidence_tier") == 1 and row.get("fixed_commit"):
            # Coinbase is the one tier-1 project whose fixed state is identified: the
            # commit labelled in D1. The hash is short and this script cannot expand it,
            # since the repository is named by URL rather than by local clone. Clone
            # coinbase/smart-wallet into the repos directory as "smart-wallet" and these
            # become candidate pairs.
            row["pair_verified"] = "fixed_state_identified_repo_not_cloned"
            row["usable_as_pair"] = None
            row["pair_note"] = (
                "Fixed state is the commit labelled in D1. Promotable to a runnable pair by "
                "cloning coinbase/smart-wallet; until then it is a defect record."
            )

    in_scope = [r for r in merged if r.get("in_scope")]
    report = {
        "total": len(merged),
        "in_scope": len(in_scope),
        "tiers_in_scope": dict(sorted(Counter(r["evidence_tier"] for r in in_scope).items())),
        "families_in_scope": dict(sorted(
            Counter(r["obligation_id"].split("-")[0] for r in in_scope).items(),
            key=lambda kv: -kv[1])),
        "distinct_obligations_in_scope": len({r["obligation_id"] for r in in_scope}),
        "in_d1_set": sum(1 for r in in_scope if r.get("in_d1_set")),
        "no_fix_commit": sum(1 for r in merged if r.get("fixed_commit") is None),
    }

    out = {
        "schema_version": 2,
        "description": (
            "SpecGuard-AA Phase D2 confirmed-defect ground truth. Merged from the first-pass "
            "collection and the second-pass audit-batch mining. Pair verification fields are "
            "filled in by scripts/verify_d2_pairs.py, which requires local clones."
        ),
        "d1_files_by_repo": D1_FILES,
        "counts": report,
        "findings": merged,
    }

    with open(args.out, "w", encoding="utf-8") as handle:
        json.dump(out, handle, indent=1)
        handle.write("\n")

    print(f"wrote {args.out}")
    for key, value in report.items():
        print(f"  {key}: {value}")

    if unresolved:
        print(f"\n{len(unresolved)} audit-batch entries could not be resolved:")
        for project, short, obligation, problem in unresolved:
            print(f"  {project:16s} {short} {obligation:8s} {problem}")
        return 1

    expected_in_scope = 77
    if report["in_scope"] != expected_in_scope:
        print(f"\nFAIL: expected {expected_in_scope} in-scope findings, got {report['in_scope']}")
        return 1

    print(f"\nOK: {report['in_scope']} in-scope findings, matching the Phase D record.")
    return 0


if __name__ == "__main__":
    sys.exit(build())
