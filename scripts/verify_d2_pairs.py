#!/usr/bin/env python3
"""
Fill in the pair-verification fields of d2_ground_truth_verified.json by inspecting
local clones of the four target repositories.

For every in-scope finding with a fixed commit this script:
  * confirms the commit exists in the clone
  * records the real parent as the vulnerable commit, and flags any disagreement
    with the recorded value
  * lists the Solidity source files the fix touched, excluding tests and scripts
  * classifies the pair as clean, broad or very_broad by how many source files changed
  * records whether the fix touches a contract that was labelled in D1

A pair is runnable when it is clean AND touches a D1-labelled contract. Those are the
pairs the end-to-end detection experiment uses.

Clone the four repositories first, with full history:

    mkdir -p ~/d2_repos && cd ~/d2_repos
    git clone https://github.com/zerodevapp/kernel.git kernel-v3
    git clone https://github.com/alchemyplatform/modular-account.git
    git clone -b develop https://github.com/SoulWallet/soul-wallet-contract.git
    git clone https://github.com/pimlicolabs/erc20-paymaster.git

Shallow clones will not work: the mined commits are deep in history.

Usage:
    python3 verify_d2_pairs.py --gt corpus/phase_d/d2_ground_truth_verified.json \
                               --repos ~/d2_repos [--write]
"""

import argparse
import json
import os
import subprocess
import sys
from collections import Counter

NOISE_PREFIXES = (
    "test/", "tests/", "gas/", "gas-snapshots/", "script/", "scripts/",
    ".github/", "docs/", "audits/", "lib/",
)

CLEAN_MAX_SOURCE_FILES = 3
BROAD_MAX_SOURCE_FILES = 8


def git(repo_dir, *args):
    result = subprocess.run(
        ["git", "-C", repo_dir] + list(args),
        capture_output=True, text=True, errors="replace",
    )
    if result.returncode != 0:
        return None
    return result.stdout


def classify(source_files):
    count = len(source_files)
    if count == 0:
        return "no_source_change"
    if count <= CLEAN_MAX_SOURCE_FILES:
        return "clean"
    if count <= BROAD_MAX_SOURCE_FILES:
        return "broad"
    return "very_broad"


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--gt", required=True)
    parser.add_argument("--repos", required=True,
                        help="directory holding the four clones")
    parser.add_argument("--write", action="store_true",
                        help="write the verified fields back into --gt")
    parser.add_argument("--expect-runnable", type=int, default=19)
    args = parser.parse_args()

    with open(args.gt, "r", encoding="utf-8") as handle:
        blob = json.load(handle)
    findings = blob["findings"]
    d1_files = blob["d1_files_by_repo"]
    repos_root = os.path.expanduser(args.repos)

    missing_repos = []
    for repo in d1_files:
        if not os.path.isdir(os.path.join(repos_root, repo, ".git")):
            missing_repos.append(repo)
    if missing_repos:
        print(f"FAIL: these clones are missing from {repos_root}: {', '.join(missing_repos)}")
        print("Clone them with full history, as the docstring shows, then re-run.")
        return 1

    stats = Counter()
    parent_mismatches = []
    runnable = []

    for entry in findings:
        repo = entry.get("target_repo", "")
        fixed = entry.get("fixed_commit")

        if repo not in d1_files:
            entry["pair_verified"] = "not_applicable_contest_snapshot"
            entry["usable_as_pair"] = False
            stats["contest_snapshot"] += 1
            continue
        if not fixed:
            entry["pair_verified"] = "no_fix_commit_identified"
            entry["usable_as_pair"] = False
            stats["no_fix_commit"] += 1
            continue

        repo_dir = os.path.join(repos_root, repo)
        header = git(repo_dir, "show", "--no-patch", "--format=%H%x09%P%x09%ci", fixed)
        if not header:
            entry["pair_verified"] = "commit_not_found"
            entry["usable_as_pair"] = False
            stats["commit_not_found"] += 1
            continue

        full_hash, parents, date = (header.strip().split("\t") + ["", ""])[:3]
        parent_list = parents.split()
        entry["fixed_commit"] = full_hash
        entry["fix_date"] = date
        entry["is_merge"] = len(parent_list) > 1

        real_parent = parent_list[0] if parent_list else None
        recorded = entry.get("vulnerable_commit")
        if recorded and real_parent and recorded != real_parent:
            parent_mismatches.append((entry["finding_id"], recorded[:8], real_parent[:8]))
            entry["vulnerable_commit_recorded"] = recorded
        entry["vulnerable_commit"] = real_parent

        names = git(repo_dir, "show", "--name-only", "--format=", full_hash) or ""
        changed = [line.strip() for line in names.splitlines() if line.strip()]
        source = [
            f for f in changed
            if f.endswith(".sol") and not f.startswith(NOISE_PREFIXES)
        ]
        entry["files_changed_total"] = len(changed)
        entry["source_files_changed"] = source

        verdict = classify(source)
        entry["pair_verified"] = verdict
        entry["usable_as_pair"] = verdict in ("clean", "broad")
        stats[verdict] += 1

        hits = [f for f in source if f in d1_files[repo]]
        entry["touches_d1_contract"] = bool(hits)
        entry["d1_contracts_touched"] = hits

        if verdict == "clean" and hits and entry.get("in_scope"):
            runnable.append(entry)
            entry["runnable_pair"] = True
        else:
            entry["runnable_pair"] = False

    in_scope = [e for e in findings if e.get("in_scope")]
    blob["counts"]["pair_verification"] = {
        "classification": dict(sorted(stats.items())),
        "usable_as_pair": sum(1 for e in in_scope if e.get("usable_as_pair")),
        "touches_d1_contract": sum(1 for e in in_scope if e.get("touches_d1_contract")),
        "runnable_pairs": len(runnable),
    }

    print(f"in scope: {len(in_scope)}")
    for key, value in sorted(stats.items()):
        print(f"  {key}: {value}")
    print(f"  usable as pair: {blob['counts']['pair_verification']['usable_as_pair']}")
    print(f"  runnable pairs: {len(runnable)}")

    print("\nRUNNABLE PAIRS (clean + touches a D1 contract) — input to the detection experiment")
    for entry in sorted(runnable, key=lambda e: (e["target_repo"], e["obligation_id"])):
        files = ",".join(entry["d1_contracts_touched"])[:46]
        print(f"  {entry['obligation_id']:8s} {entry['target_repo']:21s} "
              f"{entry['fixed_commit'][:8]} {files:46s} {entry.get('commit_subject','')[:44]}")

    if parent_mismatches:
        print(f"\n{len(parent_mismatches)} recorded vulnerable commits disagree with the real parent:")
        for fid, recorded, real in parent_mismatches:
            print(f"  {fid:26s} recorded {recorded}  actual {real}")
        print("The actual parent has been written in. Check these before using them as pairs.")

    if args.write:
        with open(args.gt, "w", encoding="utf-8") as handle:
            json.dump(blob, handle, indent=1)
            handle.write("\n")
        print(f"\nwrote {args.gt}")
    else:
        print("\n(dry run; pass --write to save)")

    if len(runnable) != args.expect_runnable:
        print(f"\nNOTE: expected {args.expect_runnable} runnable pairs, found {len(runnable)}.")
        print("Do not silently accept this. Either a clone is at a different revision, or the")
        print("classification thresholds differ from the Phase D run. Report the number and the")
        print("per-pair table above to the supervisor before starting the detection experiment.")
        return 1

    print(f"\nOK: {len(runnable)} runnable pairs, matching the Phase D record.")
    return 0


if __name__ == "__main__":
    sys.exit(main())
