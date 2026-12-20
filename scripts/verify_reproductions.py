# SPDX-License-Identifier: MIT
"""
CI Verification Script for Step G2: Standalone Witness Reproductions.

Runs every ``*.t.sol`` directly under ``contracts/test/reproductions/`` with
``forge test --json`` and a credential-free environment. Asserts that EVERY
reproduction script FAILS due to an assertion violation (NOT passing, NOT
compiling with errors, NOT reverting in setUp).

A passing reproduction script is a defect in the reporter (Paper §6).
"""

from __future__ import annotations

import argparse
import glob
import json
import os
import shutil
import subprocess
import sys
from typing import Any, Dict, List, Optional, Tuple


def _extract_json(stdout: str) -> Optional[Dict[str, Any]]:
    if not stdout:
        return None
    start = stdout.find("{")
    end = stdout.rfind("}")
    if start != -1 and end != -1 and end > start:
        try:
            return json.loads(stdout[start : end + 1])
        except Exception:
            return None
    return None


def _clean_env() -> Dict[str, str]:
    scrub = {
        "OPENAI_API_KEY",
        "ANTHROPIC_API_KEY",
        "AZURE_OPENAI_API_KEY",
        "GEMINI_API_KEY",
        "GOOGLE_API_KEY",
        "LLM_API_KEY",
        "HF_TOKEN",
        "PYTHONPATH",
    }
    env = {
        k: v
        for k, v in os.environ.items()
        if k.upper() not in scrub
        and not k.upper().endswith("_API_KEY")
        and not k.upper().endswith("_SECRET_KEY")
    }
    env["SPECGUARD_DISABLE_LLM"] = "1"
    return env


def _verify_single_repro(forge_path: str, repro_path: str, timeout: int = 60) -> Tuple[bool, str]:
    rel_path = repro_path.replace("\\", "/")
    cmd = [forge_path, "test", "--json", "--match-path", rel_path]
    res = subprocess.run(
        cmd,
        capture_output=True,
        encoding="utf-8",
        errors="replace",
        env=_clean_env(),
        timeout=timeout,
    )
    data = _extract_json(res.stdout or "")
    if data is None:
        return False, f"HARNESS_ERROR: unparseable JSON (exit code {res.returncode})"

    total = 0
    failed = 0
    setup_errors: List[str] = []

    for _ck, cdata in data.items():
        if not isinstance(cdata, dict):
            continue
        if cdata.get("error"):
            setup_errors.append(str(cdata["error"]))
        for tname, tdata in cdata.get("test_results", {}).items():
            if not isinstance(tdata, dict):
                continue
            total += 1
            status = tdata.get("status")
            reason = str(tdata.get("reason") or "")
            is_fail = (isinstance(status, str) and status.lower() in ("failure", "failed")) or (
                isinstance(status, dict) and ("Failure" in status or "failed" in status)
            )
            if is_fail:
                if "setup failed" in reason.lower() or "revert: setup" in reason.lower():
                    setup_errors.append(f"{tname}: {reason}")
                else:
                    failed += 1

    if setup_errors:
        return False, f"HARNESS_ERROR (setUp): {'; '.join(setup_errors)}"
    if total == 0:
        return False, "HARNESS_ERROR: zero tests executed"
    if failed == 0:
        return False, "REPORTER DEFECT: reproduction script PASSED instead of failing"
    return True, f"OK: failed as expected ({failed}/{total} failing tests)"


def main() -> int:
    parser = argparse.ArgumentParser(description="Verify every reproduction script fails standalone.")
    parser.add_argument("--repro-dir", default="contracts/test/reproductions")
    parser.add_argument("--require-nonempty", action="store_true")
    args = parser.parse_args()

    repro_files = sorted(glob.glob(os.path.join(args.repro_dir, "*.t.sol")))
    if not repro_files:
        msg = f"No reproduction scripts found in {args.repro_dir}."
        if args.require_nonempty:
            print(f"[FAIL] {msg}", file=sys.stderr)
            return 1
        print(f"[SKIP] {msg}")
        return 0

    forge_path = shutil.which("forge")
    if not forge_path:
        print("[FAIL] 'forge' binary not found on PATH.", file=sys.stderr)
        return 1

    all_ok = True
    for path in repro_files:
        ok, detail = _verify_single_repro(forge_path, path)
        tag = "PASS" if ok else "FAIL"
        print(f"[{tag}] {path}: {detail}")
        if not ok:
            all_ok = False

    return 0 if all_ok else 1


if __name__ == "__main__":
    raise SystemExit(main())
