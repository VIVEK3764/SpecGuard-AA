# SPDX-License-Identifier: MIT
"""
Worked-Examples Smoke Evaluation (Task 3.4).

Runs the active extraction -> binding -> backend validation stages (NO live LLM calls)
across the handwritten worked examples in `contracts/src/worked_examples/`, using real
Slither, Foundry (`forge`), and Anvil (`debug_traceCall`).
Writes `benchmark/stage4_validation/VALIDATION_EVAL_RESULTS.md`.
"""

from __future__ import annotations

import os
import sys
import time
from collections import Counter
from pathlib import Path

ROOT_DIR = Path(__file__).resolve().parent.parent
if str(ROOT_DIR) not in sys.path:
    sys.path.insert(0, str(ROOT_DIR))

_foundry_bin = os.path.expanduser("~/.foundry/bin")
if os.path.isdir(_foundry_bin) and _foundry_bin not in os.environ.get("PATH", ""):
    os.environ["PATH"] = _foundry_bin + os.pathsep + os.environ.get("PATH", "")

from specguard.backends.differential_sim import DifferentialSimBackend
from specguard.backends.foundry_fuzz import FoundryFuzzBackend
from specguard.backends.trace_monitor import TraceMonitorBackend
from specguard.binding.binder import NormalizerAndBinder
from specguard.extractor import extract_facts
from specguard.models import Property, PropertyType, Role

WORKED_DIR = "contracts/src/worked_examples"
OUT_PATH = ROOT_DIR / "benchmark" / "stage4_validation" / "VALIDATION_EVAL_RESULTS.md"

CASES = [
    ("SessionAccount.sol", "SMOKE-SES-TARGET", PropertyType.SESSION, Role.ACCOUNT, "signedBy(op, K)", "permittedTarget(op, K)", "VIOLATED", "fuzz"),
    ("SessionAccount_Enforced.sol", "SMOKE-SES-ENFORCED", PropertyType.SESSION, Role.ACCOUNT, "signedBy(op, K)", "permittedTarget(op, K)", "HELD", "fuzz"),
    ("ExpirySessionAccount.sol", "SMOKE-SES-EXPIRY", PropertyType.SESSION, Role.ACCOUNT, "signedBy(op, K)", "before(block.timestamp, expiry)", "VIOLATED", "fuzz"),
    ("DelegatedAccount.sol", "SMOKE-DEL-TARGET", PropertyType.SESSION, Role.ACCOUNT, "signedBy(op, K)", "permittedTarget(op, K)", "VIOLATED", "fuzz"),
    ("CouponPaymaster.sol", "SMOKE-PM-REPLAY", PropertyType.PAYMASTER, Role.PAYMASTER, "validCoupon(op)", "singleUse(coupon)", "VIOLATED", "fuzz"),
    ("CouponPaymaster_Compliant.sol", "SMOKE-PM-COMP", PropertyType.PAYMASTER, Role.PAYMASTER, "validCoupon(op)", "singleUse(coupon)", "HELD", "fuzz"),
    ("SimpleOwnerAccount.sol", "SMOKE-AUTH-CLEAN", PropertyType.AUTH, Role.ACCOUNT, "true", "signedBy(op, owner)", "HELD", "fuzz"),
    ("CouponPaymaster.sol", "SMOKE-BUNDLE-VULN", PropertyType.SIM, Role.PAYMASTER, "validCoupon(op)", "at most one op per coupon in bundle", "VIOLATED", "sim"),
    ("CouponPaymaster_Compliant.sol", "SMOKE-BUNDLE-COMP", PropertyType.SIM, Role.PAYMASTER, "validCoupon(op)", "at most one op per coupon in bundle", "HELD", "sim"),
    ("ScopeAccountViolating.sol", "SMOKE-SCOPE-VIOL", PropertyType.SCOPE, Role.ACCOUNT, "simulatingValidation(op)", "NOT forbiddenOpcodeExecuted(tr)", "VIOLATED", "trace"),
    ("ScopeAccountTwoLevelInternal.sol", "SMOKE-SCOPE-2LVL", PropertyType.SCOPE, Role.ACCOUNT, "simulatingValidation(op)", "NOT forbiddenOpcodeExecuted(tr)", "VIOLATED", "trace"),
    ("ScopeAccountBalancesVar.sol", "SMOKE-SCOPE-BALVAR", PropertyType.SCOPE, Role.ACCOUNT, "simulatingValidation(op)", "NOT forbiddenOpcodeExecuted(tr)", "HELD", "trace"),
    ("ScopeAccountCompliant.sol", "SMOKE-SCOPE-COMP", PropertyType.SCOPE, Role.ACCOUNT, "simulatingValidation(op)", "NOT forbiddenOpcodeExecuted(tr)", "HELD", "trace"),
]


def main() -> None:
    binder = NormalizerAndBinder()
    backends = {
        "fuzz": FoundryFuzzBackend(),
        "trace": TraceMonitorBackend(),
        "sim": DifferentialSimBackend(),
    }

    rows = []
    outcomes: Counter[str] = Counter()
    matched = 0

    for fname, pid, ptype, role, pre, req, expected, bkey in CASES:
        path = f"{WORKED_DIR}/{fname}"
        t0 = time.time()
        facts = extract_facts(path)
        prop = Property(
            property_id=pid,
            template_type=ptype,
            target_role=role,
            precondition=pre,
            required_condition=req,
            source_chunk_ids=["ERC4337-ACC-002" if ptype != PropertyType.SCOPE else "ERC7562-SCOPE-001"],
        )
        binding = binder.bind(prop, facts)
        res = backends[bkey].validate(prop, binding, facts)
        elapsed = round(time.time() - t0, 2)
        outcomes[res.outcome.value] += 1
        ok = res.outcome.value == expected
        if ok:
            matched += 1
        detail = (res.failing_obligation_id or res.error_message or "").replace("\n", " ")[:90]
        rows.append(
            f"| `{fname}` | `{pid}` | `{backends[bkey].__class__.__name__}` | `{binding.status.value}` | `{expected}` | `{res.outcome.value}` | {'YES' if ok else 'NO'} | {elapsed:.2f}s | {detail} |"
        )
        print(f"[{ 'OK' if ok else 'DIFF' }] {fname:<34} {pid:<20} exp={expected:<9} got={res.outcome.value:<13} ({elapsed:.2f}s) {detail}")

    dist_rows = "\n".join(f"| `{k}` | {v} |" for k, v in sorted(outcomes.items()))
    OUT_PATH.parent.mkdir(parents=True, exist_ok=True)
    md = f"""# Worked-Examples Validation Smoke Results (Task 3.4)

> Generated automatically by `scripts/run_worked_examples_eval.py` (cache/no-LLM mode using live Slither, Foundry, and Anvil `debug_traceCall`).

**Matched Expected Outcome**: {matched} / {len(CASES)}

## Outcome Distribution

| Outcome | Count |
| :--- | :---: |
{dist_rows}

## Per-Fixture Results

| Contract | Property ID | Backend | Binding Status | Expected | Actual Outcome | Match | Time | Detail |
| :--- | :--- | :--- | :---: | :---: | :---: | :---: | :---: | :--- |
{chr(10).join(rows)}
"""
    OUT_PATH.write_text(md, encoding="utf-8")
    print(f"\nMatched {matched}/{len(CASES)}. Saved {OUT_PATH}")


if __name__ == "__main__":
    main()
