# SPDX-License-Identifier: MIT
"""
Generate benchmark/stage4_validation/BACKEND_COVERAGE.md (Task 3.3).
Maps every obligation family in the inventory to the backend(s) that can validate it,
explicitly marking unreachable families as a limitation.
"""

from __future__ import annotations

import json
from collections import Counter
from pathlib import Path

ROOT_DIR = Path(__file__).resolve().parent.parent
D1_PATH = ROOT_DIR / "corpus" / "phase_d" / "d1_labels_ALL.json"
OUT_PATH = ROOT_DIR / "benchmark" / "stage4_validation" / "BACKEND_COVERAGE.md"

# Authoritative mapping of all 14 obligation families to active tri-backend suite.
# Unreachable families are named explicitly as limitations (Task 3.3).
FAMILY_BACKEND_MAP = {
    "AUTH": ("FoundryFuzzBackend", "Partial", "Account/validator authorization checks via validateUserOp; EIP-7702 delegation lifecycle is out of scope."),
    "COD": ("None (Unreachable)", "No", "COD-010 compares EXTCODEHASH across two bundle validations; no active backend snapshots code hashes between rounds."),
    "DIG": ("FoundryFuzzBackend", "Partial", "Local-digest path binding is modeled for SESSION/AUTH tests; dedicated differential single-field BIND harness is not yet implemented."),
    "EREP": ("None (Unreachable)", "No", "EREP-050/055/070 require bundler stake lookup and multi-round gas/context comparison; no active backend checks reputation/context drift."),
    "LIM": ("None (Unreachable)", "No", "LIM-020/030 require EntryPoint context-size and gas-slack enforcement across bundle simulation; not yet asserted in any backend."),
    "MOD": ("None (Unreachable)", "No", "ERC-7579/6900 module install/uninstall, type confusion, and plugin dispatch lack a general execution harness (target binding returns UNVALIDATABLE)."),
    "OP": ("TraceMonitorBackend", "Partial", "Anvil debug_traceCall catches OP-011, OP-012, OP-013, OP-041, OP-061, OP-080 on single-op validation; OP-020/051-055/062/070 need bundler/precompile semantics."),
    "ORD": ("DifferentialSimBackend", "Partial", "Bundle ordering / two-loop consumption ordering via EntryPointSimulations.handleOps (default n=2) covers single-use paymaster resources; arbitrary state ordering is not generalized."),
    "PAY": ("FoundryFuzzBackend / DifferentialSimBackend", "Partial", "Coupon replay is checked directly against a real EntryPoint + depositTo (FoundryFuzz) and in a 2-op handleOps bundle (DifferentialSim); ERC-20/oracle paymasters need external token/price mocks."),
    "PRE": ("None (Unreachable)", "No", "Pre-deployment / counterfactual / initCode factory obligations have no active backend harness."),
    "SES": ("FoundryFuzzBackend", "Yes (for CLASSIC/BATCH/ERC-7579/raw20)", "Fuzzes unauthorized targets and expired timestamps using real keys/vm.sign and derived admin setters; plugin-dispatched accounts return UNVALIDATABLE."),
    "SIG": ("FoundryFuzzBackend", "Partial", "Unauthorized signer rejection is fuzzed via bound private keys + vm.sign; ERC-1271 / malleability edge cases are not yet separate obligation templates."),
    "STO": ("TraceMonitorBackend", "Partial", "Anvil debug_traceCall tracks storage slot ownership for STO-010/STO-021; STO-022/031-033 (staked entity & initCode rules) and STO-040 are not fully automated."),
    "WEB": ("None (Unreachable)", "No", "WebAuthn / P-256 (secp256r1) ceremony, clientDataJSON challenge binding, and r/s range checks have no backend harness."),
}


def main() -> None:
    d1 = json.loads(D1_PATH.read_text(encoding="utf-8"))
    fam_counts: Counter[str] = Counter()
    fam_absent: Counter[str] = Counter()
    sample_obs = list(d1["contracts"][0]["labels"].keys())
    for oid in sample_obs:
        fam_counts[oid.split("-", 1)[0]] += 1
    for c in d1["contracts"]:
        for oid, meta in c["labels"].items():
            if meta.get("label") == "applicable_absent":
                fam_absent[oid.split("-", 1)[0]] += 1

    rows = []
    unreachable = []
    for fam in sorted(fam_counts):
        backend, reachable, notes = FAMILY_BACKEND_MAP.get(fam, ("None (Unreachable)", "No", "No backend mapping defined."))
        if reachable == "No":
            unreachable.append(fam)
        rows.append(
            f"| `{fam}` | {fam_counts[fam]} | {fam_absent[fam]} | {backend} | {reachable} | {notes} |"
        )

    OUT_PATH.parent.mkdir(parents=True, exist_ok=True)
    md = f"""# Backend Coverage by Obligation Family (Task 3.3)

> Generated automatically by `scripts/generate_backend_coverage.py` from `corpus/phase_d/d1_labels_ALL.json`.

**Active Backends**: `FoundryFuzzBackend`, `TraceMonitorBackend` (Anvil `debug_traceCall` + `EntryPointSimulations` fallback), `DifferentialSimBackend` (`EntryPointSimulations.handleOps`, parameterized `n >= 2`).  
Note: `FoundryFuzzBackend` contains **zero** occurrences of `handleOps`; cross-operation bundle validation is performed exclusively by `DifferentialSimBackend`.

| Family | Obligations | D1 Absent Cells | Backend(s) | Reachable | Notes / Limitations |
| :--- | :---: | :---: | :--- | :---: | :--- |
{chr(10).join(rows)}

## Unreachable Families (Explicit Limitation)

No active backend can currently validate these **{len(unreachable)} obligation families**: {', '.join(f'`{f}`' for f in unreachable)}.

Their obligations remain in the D1/inventory counts so recall denominators stay honest rather than inflating coverage by omitting hard families.
"""
    OUT_PATH.write_text(md, encoding="utf-8")
    print(f"Total families: {len(fam_counts)}, unreachable: {unreachable}")
    print(f"Wrote {OUT_PATH}")


if __name__ == "__main__":
    main()
