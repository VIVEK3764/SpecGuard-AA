# SPDX-License-Identifier: MIT
"""
Collect real VIOLATED harnesses from runs/full/*.json and emit self-contained
vendored reproduction scripts under contracts/test/reproductions/ (Task 4.2 / Step G2).

Every emitted file is verified immediately afterward by
scripts/verify_reproductions.py --repro-dir contracts/test/reproductions --require-nonempty.
"""

from __future__ import annotations

import json
import re
import shutil
import subprocess
import sys
from pathlib import Path

ROOT_DIR = Path(__file__).resolve().parent.parent
RUNS_DIR = ROOT_DIR / "runs" / "full"
GEN_DIR = ROOT_DIR / "contracts" / "test" / "generated"
REPRO_DIR = ROOT_DIR / "contracts" / "test" / "reproductions"


def _clean_id(pid: str) -> str:
    return re.sub(r"[^a-zA-Z0-9_]", "_", pid)


def main() -> int:
    REPRO_DIR.mkdir(parents=True, exist_ok=True)
    emitted = []

    for jp in sorted(RUNS_DIR.glob("*.json")):
        if jp.name == "dry_run_cost_estimate.json":
            continue
        data = json.loads(jp.read_text(encoding="utf-8"))
        src_rel = data.get("source_path", "")
        src_path = ROOT_DIR / src_rel
        contract_name = data.get("contract_name", jp.stem)
        version = data.get("protocol_version", "0.7")

        for pr in data.get("properties", []):
            if pr.get("outcome") != "VIOLATED":
                continue
            pid = pr.get("property_id", "")
            cid = _clean_id(pid)
            candidates = [
                GEN_DIR / f"Test_{cid}.t.sol",
                GEN_DIR / f"Test_BundleDiff_{cid}.t.sol",
            ]
            gen_file = next((p for p in candidates if p.exists()), None)
            if gen_file is None or not src_path.exists():
                print(f"[SKIP] Missing generated harness or source for {contract_name} / {pid}")
                continue

            vendor_name = f"{contract_name}.sol"
            vendor_path = REPRO_DIR / vendor_name
            shutil.copy2(src_path, vendor_path)

            code = gen_file.read_text(encoding="utf-8")
            # Guard against cross-contract property_id collisions in shared generated/ dir
            target_match = re.search(r"//\s*Target:\s*([A-Za-z0-9_]+)", code)
            if target_match and target_match.group(1) != contract_name:
                print(
                    f"[SKIP] {gen_file.name} targets {target_match.group(1)}, not {contract_name} "
                    f"(collision on {pid})"
                )
                continue
            # Rewrite target contract import to point directly to vendored sibling source
            code = re.sub(
                rf'import\s+"[^"]*{re.escape(src_path.name)}";',
                f'import "./{vendor_name}";',
                code,
            )
            # Ensure Solidity test contract name is unique inside reproductions/
            code = re.sub(
                rf"\bcontract\s+Test_(?:BundleDiff_)?{re.escape(cid)}\b",
                f"contract Repro_{contract_name}_{cid}",
                code,
            )

            header = (
                "// SpecGuard-AA Standalone Reproduction (Task 4.2 / Step G2)\n"
                f"// Contract: {contract_name} | Property: {pid} | Obligation: {pr.get('obligation_id')}\n"
                f"// Backend: {pr.get('backend')} | EntryPoint Version: {version}\n"
                f"// Vendored Source: ./{vendor_name}\n"
            )
            out_name = f"Repro_{contract_name}_{cid}.t.sol"
            out_path = REPRO_DIR / out_name
            out_path.write_text(header + code, encoding="utf-8")
            emitted.append(out_path)
            print(f"[EMIT] {out_path.relative_to(ROOT_DIR)} (vendored ./{vendor_name})")

    print(f"Total emitted reproductions: {len(emitted)}")
    if not emitted:
        print("No VIOLATED properties found in runs/full/ — nothing emitted.")
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
