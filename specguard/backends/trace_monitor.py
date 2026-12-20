# SPDX-License-Identifier: MIT
"""
EVM Trace Monitor Backend for SpecGuard-AA — Step F3.

Evaluates compiled ERC-7562 O_Sigma rules against an instrumented EVM execution
trace captured via either:
  1. Anvil / RPC ``debug_traceCall`` with a custom JS tracer recording per-step
     (opcode, depth, executing address, storage slot + owning/associated address,
     call target, call value, and return status) — primary path for live or
     forked/deployed contracts.
  2. Foundry ``forge test --json -vvvv`` harness executing through the real
     ``EntryPointSimulations.simulateValidation`` path — fallback when no Anvil
     RPC endpoint is configured.

Every violation is reported by its normative ERC-7562 rule identifier
(e.g. ``OP-011``, ``OP-012``, ``OP-013``, ``OP-041``, ``OP-061``, ``OP-080``,
``STO-010``, ``STO-021``). All decisions use structured trace/JSON data only
(Rule B — never console substring checks or source-text regexes).
"""

from __future__ import annotations

import json
import os
import re
import shutil
import subprocess
import urllib.request
from dataclasses import dataclass
from typing import Any, Dict, List, Optional, Tuple

from specguard.backends.base import ValidationBackend
from specguard.models import (
    ContractFacts,
    Outcome,
    Property,
    PropertyBinding,
    PropertyType,
    Role,
    ValidationResult,
    Witness,
)

# Valid 20-byte hex defaults (canonical ERC-4337 v0.7 EntryPoint + test sender)
DEFAULT_ENTRY_POINT = "0x0000000071727de22e5e9d8baf0edac6f37da032"
DEFAULT_SENDER = "0x0000000000000000000000000000000000002222"

# ---------------------------------------------------------------------------
# ERC-7562 rule identifiers evaluated by the trace monitor.
# ---------------------------------------------------------------------------

# OP-011: forbidden environment opcodes
_FORBIDDEN_ENV_OPCODES: frozenset[str] = frozenset(
    {
        "TIMESTAMP",
        "NUMBER",
        "PREVRANDAO",
        "DIFFICULTY",
        "BLOCKHASH",
        "COINBASE",
        "BASEFEE",
        "BLOBHASH",
        "BLOBBASEFEE",
        "GASLIMIT",
        "GASPRICE",
        "ORIGIN",
        "SELFBALANCE",
    }
)

# OP-013: destructive / invalid opcodes
_FORBIDDEN_DESTRUCTIVE_OPCODES: frozenset[str] = frozenset(
    {"CREATE", "CREATE2", "SELFDESTRUCT", "INVALID"}
)

# OP-012: GAS must be immediately followed by a *CALL opcode
_CALL_OPCODES: frozenset[str] = frozenset(
    {"CALL", "CALLCODE", "DELEGATECALL", "STATICCALL", "CREATE", "CREATE2"}
)

# OP-061: CALL / CALLCODE with non-zero ETH value (except to EntryPoint)
_VALUE_CALL_OPCODES: frozenset[str] = frozenset({"CALL", "CALLCODE"})

# STO-010 / STO-021: storage access opcodes with slot provenance
_STORAGE_OPCODES: frozenset[str] = frozenset({"SLOAD", "SSTORE", "TLOAD", "TSTORE"})

# OP-080: BALANCE / SELFBALANCE
_BALANCE_OPCODES: frozenset[str] = frozenset({"BALANCE", "SELFBALANCE"})

# OP-041: EXTCODE* family
_EXTCODE_OPCODES: frozenset[str] = frozenset(
    {"EXTCODESIZE", "EXTCODECOPY", "EXTCODEHASH", "EXTCALL"}
)


# ---------------------------------------------------------------------------
# Custom JS tracer for Anvil / Geth debug_traceCall (Step F3)
# ---------------------------------------------------------------------------

# Captures per step: opcode, depth, executing address, storage slot + owning
# address (via keccak256 slot-association tracking), call target & value, and
# return status.
ANVIL_ERC7562_JS_TRACER = """\
{
    steps: [],
    keccakPreimages: {},
    step: function(log, db) {
        var op = log.op.toString();
        var depth = log.getDepth();
        var addr = toHex(log.contract.getAddress());
        var entry = {
            op: op,
            depth: depth,
            address: addr,
            gas: log.getGas(),
            storageKey: "",
            storageOwner: "",
            storageValue: "",
            to: "",
            value: "0",
            returnStatus: log.getError() ? 0 : 1
        };
        if (op === "SLOAD" || op === "SSTORE" || op === "TLOAD" || op === "TSTORE") {
            var slot = log.stack.peek(0).toString(16);
            entry.storageKey = "0x" + slot.padStart(64, "0");
            entry.storageOwner = this.keccakPreimages[entry.storageKey] || addr;
            if (op === "SSTORE" || op === "TSTORE") {
                entry.storageValue = "0x" + log.stack.peek(1).toString(16).padStart(64, "0");
            }
        } else if (op === "CALL" || op === "CALLCODE" || op === "DELEGATECALL" || op === "STATICCALL") {
            entry.to = "0x" + log.stack.peek(1).toString(16).slice(-40).padStart(40, "0");
            if (op === "CALL" || op === "CALLCODE") {
                entry.value = log.stack.peek(2).toString(10);
            }
        } else if (op === "KECCAK256") {
            var ofs = parseInt(log.stack.peek(0).toString(10), 10);
            var len = parseInt(log.stack.peek(1).toString(10), 10);
            if (len >= 64) {
                var mem = log.memory.slice(ofs, ofs + 32);
                var keyAddr = "0x" + toHex(mem).slice(-40).padStart(40, "0");
                this._pendingOwner = keyAddr;
            }
        }
        if (this._prevOp === "KECCAK256" && this._pendingOwner) {
            var hash = "0x" + log.stack.peek(0).toString(16).padStart(64, "0");
            this.keccakPreimages[hash] = this._pendingOwner;
            this._pendingOwner = "";
        }
        this._prevOp = op;
        this.steps.push(entry);
    },
    fault: function(log, db) {
        this.steps.push({
            op: log.op.toString(),
            depth: log.getDepth(),
            address: toHex(log.contract.getAddress()),
            gas: log.getGas(),
            returnStatus: 0
        });
    },
    result: function(ctx, db) {
        return {
            steps: this.steps,
            output: toHex(ctx.output),
            error: ctx.error || ""
        };
    }
}
"""


# ---------------------------------------------------------------------------
# Trace event and violation dataclasses
# ---------------------------------------------------------------------------


@dataclass
class TraceEvent:
    """Single step in an instrumented EVM execution trace."""

    opcode: str
    depth: int
    address: str = ""                 # address of the contract executing this opcode
    value: int = 0                    # for CALL-type: ETH value sent
    target: str = ""                  # for CALL-type: callee address
    storage_key: str = ""             # for SLOAD/SSTORE: slot key (hex string)
    storage_value: str = ""           # for SLOAD/SSTORE: slot value (hex string)
    storage_owner: str = ""           # owning / associated address for slot provenance
    return_status: Optional[int] = 1  # 1 = ok, 0 = reverted/fault
    gas: int = 0
    index: int = 0


@dataclass
class RuleViolation:
    rule_id: str
    opcode: str
    depth: int
    address: str
    detail: str = ""


# ---------------------------------------------------------------------------
# Rule evaluation
# ---------------------------------------------------------------------------


def evaluate_rules(
    trace: List[TraceEvent],
    sender: str,
    entry_point: str,
) -> List[RuleViolation]:
    """
    Evaluate compiled ERC-7562 O_Sigma rules against *trace*.

    Storage-slot provenance (STO-010 / STO-021):
      - If ``ev.storage_owner`` is recorded: permits slots owned by / associated
        with ``sender`` or ``entry_point``; flags any other owner.
      - Otherwise falls back to checking the executing contract address.
    """
    sender_lc = sender.lower()
    ep_lc = entry_point.lower()

    violations: List[RuleViolation] = []
    seen: set[Tuple[str, str]] = set()

    def _add(rule_id: str, ev: TraceEvent, detail: str = "") -> None:
        key = (rule_id, ev.address)
        if key not in seen:
            seen.add(key)
            violations.append(
                RuleViolation(
                    rule_id=rule_id,
                    opcode=ev.opcode,
                    depth=ev.depth,
                    address=ev.address,
                    detail=detail,
                )
            )

    for i, ev in enumerate(trace):
        op = ev.opcode.upper()

        # OP-011 — forbidden environment opcodes
        if op in _FORBIDDEN_ENV_OPCODES:
            _add("OP-011", ev, f"Forbidden env opcode {op} at depth {ev.depth}")

        # OP-012 — bare GAS (not immediately before a *CALL)
        if op == "GAS":
            next_op = trace[i + 1].opcode.upper() if i + 1 < len(trace) else ""
            if next_op not in _CALL_OPCODES:
                _add("OP-012", ev, f"GAS not followed by CALL (next={next_op or 'END'})")

        # OP-013 — destructive / invalid opcodes
        if op in _FORBIDDEN_DESTRUCTIVE_OPCODES:
            _add("OP-013", ev, f"Forbidden destructive opcode {op}")

        # OP-041 — EXTCODE* against untrusted / non-associated targets
        if op in _EXTCODE_OPCODES:
            tgt_lc = ev.target.lower()
            if tgt_lc not in (sender_lc, ep_lc):
                _add(
                    "OP-041",
                    ev,
                    f"Forbidden {op} at depth {ev.depth}"
                    + (f" target={ev.target}" if ev.target else ""),
                )

        # OP-061 — CALL with non-zero ETH value (except to EntryPoint)
        if op in _VALUE_CALL_OPCODES and ev.value > 0:
            if ev.target.lower() != ep_lc:
                _add(
                    "OP-061",
                    ev,
                    f"CALL with value={ev.value} to {ev.target or '?'} (not EntryPoint)",
                )

        # OP-080 — BALANCE / SELFBALANCE
        if op in _BALANCE_OPCODES:
            _add("OP-080", ev, f"{op} used during validation (stake required)")

        # STO-010 / STO-021 — storage access with slot provenance
        if op in _STORAGE_OPCODES:
            owner_lc = ev.storage_owner.lower()
            addr_lc = ev.address.lower()
            if owner_lc:
                is_associated = owner_lc in (sender_lc, ep_lc)
                if not is_associated:
                    rule = "STO-010" if ev.depth <= 1 else "STO-021"
                    _add(
                        rule,
                        ev,
                        f"{op} slot={ev.storage_key or '?'} owned by {ev.storage_owner} "
                        f"at depth {ev.depth} (not associated with sender)",
                    )
            elif addr_lc not in (sender_lc, ep_lc, ""):
                rule = "STO-010" if ev.depth <= 1 else "STO-021"
                _add(
                    rule,
                    ev,
                    f"{op} in external contract {ev.address} at depth {ev.depth}"
                    + (f" slot={ev.storage_key}" if ev.storage_key else ""),
                )

    return violations


# ---------------------------------------------------------------------------
# Trace parsers (debug_traceCall JSON + Forge JSON)
# ---------------------------------------------------------------------------


def parse_debug_trace_call_result(result: Dict[str, Any]) -> List[TraceEvent]:
    """Parse output returned by ``ANVIL_ERC7562_JS_TRACER`` via ``debug_traceCall``."""
    events: List[TraceEvent] = []
    steps = result.get("steps", []) if isinstance(result, dict) else []
    for idx, step in enumerate(steps):
        if not isinstance(step, dict):
            continue
        raw_val = step.get("value", 0)
        try:
            value = int(str(raw_val), 0) if raw_val not in (None, "") else 0
        except ValueError:
            value = 0
        events.append(
            TraceEvent(
                opcode=str(step.get("op", "UNKNOWN")).upper(),
                depth=int(step.get("depth", 0)),
                address=str(step.get("address", "")).lower(),
                value=value,
                target=str(step.get("to", "")).lower(),
                storage_key=str(step.get("storageKey", "")).lower(),
                storage_value=str(step.get("storageValue", "")).lower(),
                storage_owner=str(step.get("storageOwner", "")).lower(),
                return_status=step.get("returnStatus", 1),
                gas=int(step.get("gas", 0) or 0),
                index=idx,
            )
        )
    return events


def _parse_forge_trace_json(json_data: Dict[str, Any]) -> List[TraceEvent]:
    """Extract TraceEvent list from ``forge test --json -vvvv`` output."""
    events: List[TraceEvent] = []
    idx = 0

    for _contract_key, contract_data in json_data.items():
        if not isinstance(contract_data, dict):
            continue
        test_results = contract_data.get("test_results", {})
        for _test_name, test_data in test_results.items():
            if not isinstance(test_data, dict):
                continue
            traces = test_data.get("traces", [])
            for trace_obj in traces:
                if not isinstance(trace_obj, dict):
                    continue
                arena = trace_obj.get("arena", [])
                for node in arena:
                    if not isinstance(node, dict):
                        continue
                    address = str(node.get("address", "")).lower()
                    steps = node.get("steps", [])
                    for step in steps:
                        if not isinstance(step, dict):
                            continue
                        opcode = str(step.get("op", step.get("opcode", "UNKNOWN"))).upper()
                        depth = int(step.get("depth", 0))
                        value = int(step.get("value", 0) or 0)
                        target = str(step.get("to", step.get("target", ""))).lower()
                        storage_key = str(step.get("storage_key", step.get("key", ""))).lower()
                        storage_val = str(step.get("storage_value", step.get("val", ""))).lower()
                        storage_owner = str(step.get("storage_owner", "")).lower()
                        return_status = step.get("return_status", 1)
                        gas = int(step.get("gas", 0) or 0)
                        events.append(
                            TraceEvent(
                                opcode=opcode,
                                depth=depth,
                                address=address,
                                value=value,
                                target=target,
                                storage_key=storage_key,
                                storage_value=storage_val,
                                storage_owner=storage_owner,
                                return_status=return_status,
                                gas=gas,
                                index=idx,
                            )
                        )
                        idx += 1

    return events


def run_anvil_debug_trace_call(
    rpc_url: str,
    tx_call: Dict[str, Any],
    block_tag: str = "latest",
    timeout: int = 30,
) -> Dict[str, Any]:
    """Execute ``debug_traceCall`` with ``ANVIL_ERC7562_JS_TRACER`` against an Anvil/Geth RPC."""
    payload = json.dumps(
        {
            "jsonrpc": "2.0",
            "id": 1,
            "method": "debug_traceCall",
            "params": [tx_call, block_tag, {"tracer": ANVIL_ERC7562_JS_TRACER}],
        }
    ).encode("utf-8")
    req = urllib.request.Request(
        rpc_url,
        data=payload,
        headers={"Content-Type": "application/json"},
        method="POST",
    )
    with urllib.request.urlopen(req, timeout=timeout) as resp:
        body = json.loads(resp.read().decode("utf-8"))
    if "error" in body:
        raise RuntimeError(f"debug_traceCall RPC error: {body['error']}")
    return body.get("result", {})


# ---------------------------------------------------------------------------
# Harness generator (Forge fallback executing via real EntryPointSimulations)
# ---------------------------------------------------------------------------


def _resolve_relative_import(source_path: str, contract_name: str) -> str:
    if not source_path:
        return f'import "../../src/worked_examples/{contract_name}.sol";'
    norm_path = source_path.replace("\\", "/")
    if "contracts/" in norm_path:
        rel = norm_path.split("contracts/", 1)[-1]
        return f'import "../../{rel}";'
    return f'import "../../src/worked_examples/{contract_name}.sol";'


def _generate_harness(
    contract_name: str,
    clean_id: str,
    source_path: str = "",
    is_paymaster: bool = False,
    sender_address: str = DEFAULT_SENDER,
    entry_point_address: str = DEFAULT_ENTRY_POINT,
) -> str:
    """
    Generate a valid, compilable Foundry harness executing validation through
    the real ERC-4337 ``EntryPointSimulations.simulateValidation`` path.
    """
    import_stmt = _resolve_relative_import(source_path, contract_name)

    if is_paymaster:
        return f"""// SPDX-License-Identifier: MIT
// AUTO-GENERATED by SpecGuard-AA TraceMonitorBackend (Step F3) — do not edit.
pragma solidity ^0.8.23;

import "forge-std/Test.sol";
import "@account-abstraction/contracts/core/EntryPointSimulations.sol";
import "@account-abstraction/contracts/interfaces/PackedUserOperation.sol";
{import_stmt}

contract Test_TraceMonitor_{clean_id} is Test {{
    EntryPointSimulations public entryPoint;
    {contract_name} public target;
    address public owner = {sender_address};

    function setUp() public {{
        entryPoint = new EntryPointSimulations();
        target = new {contract_name}(address(entryPoint), owner);
        vm.deal(address(this), 10 ether);
        vm.deal(address(target), 10 ether);
        entryPoint.depositTo{{value: 10 ether}}(address(target));
    }}

    function test_obligation_{clean_id}() public {{
        PackedUserOperation memory op;
        op.sender = owner;
        op.accountGasLimits = bytes32((uint256(100_000) << 128) | uint256(100_000));
        op.gasFees = bytes32((uint256(1 gwei) << 128) | uint256(2 gwei));
        op.paymasterAndData = abi.encodePacked(address(target), uint128(100_000), uint128(100_000));
        try entryPoint.simulateValidation(op) {{}} catch {{}}
    }}
}}
"""

    return f"""// SPDX-License-Identifier: MIT
// AUTO-GENERATED by SpecGuard-AA TraceMonitorBackend (Step F3) — do not edit.
pragma solidity ^0.8.23;

import "forge-std/Test.sol";
import "@account-abstraction/contracts/core/EntryPointSimulations.sol";
import "@account-abstraction/contracts/interfaces/PackedUserOperation.sol";
{import_stmt}

contract Test_TraceMonitor_{clean_id} is Test {{
    EntryPointSimulations public entryPoint;
    {contract_name} public target;
    address public owner = {sender_address};

    function setUp() public {{
        entryPoint = new EntryPointSimulations();
        target = new {contract_name}(address(entryPoint), owner);
        vm.deal(owner, 10 ether);
        vm.deal(address(target), 10 ether);
    }}

    function test_obligation_{clean_id}() public {{
        PackedUserOperation memory op;
        op.sender = address(target);
        op.accountGasLimits = bytes32((uint256(100_000) << 128) | uint256(100_000));
        op.gasFees = bytes32((uint256(1 gwei) << 128) | uint256(2 gwei));
        // Execute through EntryPoint simulation path (not bare direct call)
        try entryPoint.simulateValidation(op) {{}} catch {{}}
    }}
}}
"""


# ---------------------------------------------------------------------------
# Backend
# ---------------------------------------------------------------------------


def _find_forge() -> Optional[str]:
    return shutil.which("forge")


class TraceMonitorBackend(ValidationBackend):
    """
    EVM Trace Monitor Backend (Step F3).

    Uses Anvil ``debug_traceCall`` with ``ANVIL_ERC7562_JS_TRACER`` when an
    ``anvil_rpc_url`` is supplied (supporting deployed/forked contracts and
    exact storage-slot provenance). Otherwise falls back to a Foundry harness
    running through ``EntryPointSimulations.simulateValidation`` with
    ``forge test --json -vvvv``.
    """

    BACKEND_NAME = "TraceMonitor"

    def __init__(
        self,
        forge_path: Optional[str] = None,
        anvil_rpc_url: Optional[str] = None,
        test_dir: str = "contracts/test/generated",
        artifact_dir: str = "contracts/test/artifacts",
        sender_address: str = DEFAULT_SENDER,
        entry_point_address: str = DEFAULT_ENTRY_POINT,
        timeout: int = 60,
    ) -> None:
        self.test_dir = test_dir
        self.artifact_dir = artifact_dir
        self.anvil_rpc_url = anvil_rpc_url or os.getenv("ANVIL_RPC_URL")
        self.sender_address = sender_address
        self.entry_point_address = entry_point_address
        self.timeout = timeout
        os.makedirs(self.test_dir, exist_ok=True)
        os.makedirs(self.artifact_dir, exist_ok=True)
        self.forge_path: Optional[str] = forge_path if forge_path is not None else _find_forge()

    def validate(
        self,
        property: Property,
        binding: PropertyBinding,
        facts: ContractFacts,
    ) -> ValidationResult:
        """
        Evaluate ERC-7562 scope rules against an instrumented EVM trace.
        Only processes SCOPE-type properties; all others return HELD immediately.
        """
        if property.template_type != PropertyType.SCOPE:
            return ValidationResult(
                outcome=Outcome.HELD,
                backend=self.BACKEND_NAME,
                property_id=property.property_id,
            )

        clean_id = re.sub(r"[^a-zA-Z0-9_]", "_", property.property_id)
        artifact_prop_dir = os.path.join(self.artifact_dir, clean_id)
        os.makedirs(artifact_prop_dir, exist_ok=True)
        raw_log_path = os.path.join(artifact_prop_dir, "trace_run.log")

        # 1. Primary path: Anvil debug_traceCall with custom ERC-7562 JS tracer
        if self.anvil_rpc_url and binding.target_expression:
            try:
                raw_trace = run_anvil_debug_trace_call(
                    rpc_url=self.anvil_rpc_url,
                    tx_call={
                        "from": self.entry_point_address,
                        "to": self.sender_address,
                        "data": binding.target_expression,
                    },
                    timeout=self.timeout,
                )
                with open(raw_log_path, "w", encoding="utf-8") as f:
                    json.dump(raw_trace, f, indent=2)
                events = parse_debug_trace_call_result(raw_trace)
                return self._build_result_from_trace(
                    trace=events,
                    harness_code=f"// Anvil debug_traceCall @ {self.anvil_rpc_url}",
                    property_id=property.property_id,
                    raw_log_path=raw_log_path,
                )
            except Exception as exc:
                with open(raw_log_path, "w", encoding="utf-8") as f:
                    f.write(f"HARNESS_ERROR (anvil debug_traceCall): {exc}\n")
                return ValidationResult(
                    outcome=Outcome.HARNESS_ERROR,
                    backend=self.BACKEND_NAME,
                    property_id=property.property_id,
                    error_message=f"Anvil debug_traceCall failed: {exc}",
                    raw_artifact_path=raw_log_path,
                )

        # 2. Fallback path: Foundry EntryPointSimulations harness (--json -vvvv)
        if not self.forge_path:
            return ValidationResult(
                outcome=Outcome.HARNESS_ERROR,
                backend=self.BACKEND_NAME,
                property_id=property.property_id,
                error_message=(
                    "Neither ANVIL_RPC_URL nor 'forge' binary is available. "
                    "Install Foundry or provide an Anvil RPC endpoint."
                ),
                raw_artifact_path=raw_log_path,
            )

        is_paymaster = facts.has_role(Role.PAYMASTER) and not facts.has_role(Role.ACCOUNT)
        harness_code = _generate_harness(
            contract_name=facts.contract_name,
            clean_id=clean_id,
            source_path=facts.source_path,
            is_paymaster=is_paymaster,
            sender_address=self.sender_address,
            entry_point_address=self.entry_point_address,
        )
        contract_test_name = f"Test_TraceMonitor_{clean_id}"
        test_file_path = os.path.join(self.test_dir, f"{contract_test_name}.t.sol")

        with open(test_file_path, "w", encoding="utf-8") as f:
            f.write(harness_code)

        cmd = [
            self.forge_path,
            "test",
            "--match-contract",
            contract_test_name,
            "--json",
            "-vvvv",
        ]

        try:
            result = subprocess.run(
                cmd,
                capture_output=True,
                encoding="utf-8",
                errors="replace",
                cwd=os.path.abspath("."),
                env=os.environ.copy(),
                timeout=self.timeout,
            )
            raw_output = (result.stdout or "") + "\n" + (result.stderr or "")
            with open(raw_log_path, "w", encoding="utf-8") as f:
                f.write(raw_output)

            return self._evaluate(
                stdout=result.stdout or "",
                returncode=result.returncode,
                harness_code=harness_code,
                property_id=property.property_id,
                raw_log_path=raw_log_path,
            )

        except subprocess.TimeoutExpired:
            with open(raw_log_path, "w", encoding="utf-8") as f:
                f.write("TIMEOUT: forge test exceeded time limit\n")
            return ValidationResult(
                outcome=Outcome.TIMEOUT,
                backend=self.BACKEND_NAME,
                property_id=property.property_id,
                error_message=f"Execution timed out after {self.timeout}s",
                raw_artifact_path=raw_log_path,
            )
        except Exception as exc:
            with open(raw_log_path, "w", encoding="utf-8") as f:
                f.write(f"HARNESS_ERROR: {exc}\n")
            return ValidationResult(
                outcome=Outcome.HARNESS_ERROR,
                backend=self.BACKEND_NAME,
                property_id=property.property_id,
                error_message=f"Harness execution error: {exc}",
                raw_artifact_path=raw_log_path,
            )

    def _evaluate(
        self,
        stdout: str,
        returncode: int,
        harness_code: str,
        property_id: str,
        raw_log_path: str,
    ) -> ValidationResult:
        """
        Parse forge JSON output, check F2 error conditions, extract trace,
        and evaluate compiled ERC-7562 O_Sigma rules.
        """
        json_data = self._extract_json(stdout)
        if json_data is None:
            return ValidationResult(
                outcome=Outcome.HARNESS_ERROR,
                backend=self.BACKEND_NAME,
                property_id=property_id,
                error_message=(
                    f"Harness compilation or execution failed "
                    f"(exit code {returncode}) — no JSON output"
                ),
                raw_artifact_path=raw_log_path,
            )

        total_tests = 0
        setup_errors: List[str] = []

        for _key, contract_data in json_data.items():
            if not isinstance(contract_data, dict):
                continue
            if contract_data.get("error"):
                setup_errors.append(str(contract_data["error"]))
            test_results = contract_data.get("test_results", {})
            for test_name, test_data in test_results.items():
                if not isinstance(test_data, dict):
                    continue
                total_tests += 1
                reason = str(test_data.get("reason") or "").lower()
                if "setup failed" in reason or "revert: setup" in reason:
                    setup_errors.append(f"{test_name}: {test_data.get('reason')}")

        if setup_errors:
            return ValidationResult(
                outcome=Outcome.HARNESS_ERROR,
                backend=self.BACKEND_NAME,
                property_id=property_id,
                error_message=f"Harness setUp/compile error: {'; '.join(setup_errors)}",
                raw_artifact_path=raw_log_path,
            )

        if total_tests == 0 and returncode != 0:
            return ValidationResult(
                outcome=Outcome.HARNESS_ERROR,
                backend=self.BACKEND_NAME,
                property_id=property_id,
                error_message="No tests executed and forge exited with error",
                raw_artifact_path=raw_log_path,
            )

        trace = _parse_forge_trace_json(json_data)
        return self._build_result_from_trace(
            trace=trace,
            harness_code=harness_code,
            property_id=property_id,
            raw_log_path=raw_log_path,
        )

    def _build_result_from_trace(
        self,
        trace: List[TraceEvent],
        harness_code: str,
        property_id: str,
        raw_log_path: str,
    ) -> ValidationResult:
        violations = evaluate_rules(
            trace,
            sender=self.sender_address,
            entry_point=self.entry_point_address,
        )

        if violations:
            first = violations[0]
            trace_event_strs = [
                f"{v.rule_id}: {v.opcode} at depth={v.depth} in {v.address}"
                + (f" — {v.detail}" if v.detail else "")
                for v in violations
            ]
            witness = Witness(
                backend=self.BACKEND_NAME,
                reproducible_test_code=harness_code,
                user_op_json={
                    "violated_rules": [v.rule_id for v in violations],
                    "violation_count": len(violations),
                },
                trace_events=trace_event_strs,
                is_valid=True,
            )
            return ValidationResult(
                outcome=Outcome.VIOLATED,
                backend=self.BACKEND_NAME,
                property_id=property_id,
                failing_obligation_id=first.rule_id,
                witness=witness,
                error_message=(
                    "ERC-7562 rule violation(s): "
                    + ", ".join(dict.fromkeys(v.rule_id for v in violations))
                ),
                raw_artifact_path=raw_log_path,
            )

        return ValidationResult(
            outcome=Outcome.HELD,
            backend=self.BACKEND_NAME,
            property_id=property_id,
            raw_artifact_path=raw_log_path,
        )

    @staticmethod
    def _extract_json(stdout: str) -> Optional[Dict[str, Any]]:
        """Extract JSON payload from forge output, skipping any warnings."""
        if not stdout:
            return None
        start = stdout.find("{")
        end = stdout.rfind("}")
        if start != -1 and end != -1 and end > start:
            try:
                return json.loads(stdout[start : end + 1])
            except Exception:
                pass
        return None
