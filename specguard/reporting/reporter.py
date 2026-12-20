# SPDX-License-Identifier: MIT
"""
Evidence-Backed Reporting, Isolated Replay (G1), Self-Contained Reproductions (G2),
and Verified Delta-Debugging Minimization (G3) for SpecGuard-AA (Paper §6).

Reporting condition:
  A SecurityReport is emitted ONLY when the witness replays in a fresh, isolated
  temp workspace containing only the target source, the reproduction test,
  foundry.toml, and lib/, with all LLM/API credentials stripped and `specguard`
  not importable — and ONLY when the specific expected test assertion fails.
"""

from __future__ import annotations

import json
import os
import re
import shutil
import subprocess
import tempfile
import uuid
from datetime import datetime, timezone
from typing import Any, Dict, List, Optional, Tuple

from specguard.models import (
    ContractFacts,
    Property,
    PropertyBinding,
    SecurityReport,
    Witness,
)

# API / LLM credential environment variables stripped during isolated replay.
_SCRUBBED_ENV_KEYS: frozenset[str] = frozenset(
    {
        "OPENAI_API_KEY",
        "ANTHROPIC_API_KEY",
        "AZURE_OPENAI_API_KEY",
        "GEMINI_API_KEY",
        "GOOGLE_API_KEY",
        "COHERE_API_KEY",
        "MISTRAL_API_KEY",
        "HF_TOKEN",
        "HUGGINGFACEHUB_API_TOKEN",
        "LLM_API_KEY",
        "OPENROUTER_API_KEY",
        "GROQ_API_KEY",
        "DEEPSEEK_API_KEY",
        "XAI_API_KEY",
        "PYTHONPATH",
    }
)

# Reducible UserOperation fields for delta debugging (Step G3).
_REDUCIBLE_HEX_FIELDS: Tuple[str, ...] = (
    "callData",
    "paymasterAndData",
    "initCode",
    "signature",
)
_REDUCIBLE_INT_FIELDS: Tuple[str, ...] = (
    "nonce",
    "callGasLimit",
    "verificationGasLimit",
    "preVerificationGas",
    "maxFeePerGas",
    "maxPriorityFeePerGas",
)


def _find_forge() -> Optional[str]:
    return shutil.which("forge")


def _build_clean_env(base_env: Optional[Dict[str, str]] = None) -> Dict[str, str]:
    """Return a copy of the environment stripped of API keys, LLM creds, and PYTHONPATH."""
    src = os.environ if base_env is None else base_env
    clean: Dict[str, str] = {}
    for k, v in src.items():
        ku = k.upper()
        if ku in _SCRUBBED_ENV_KEYS or ku.endswith("_API_KEY") or ku.endswith("_SECRET_KEY"):
            continue
        clean[k] = v
    clean["SPECGUARD_DISABLE_LLM"] = "1"
    return clean


def _extract_json(stdout: str) -> Optional[Dict[str, Any]]:
    """Extract JSON payload from forge stdout, ignoring warnings/preamble."""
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


def _base_test_name(full_name: str) -> str:
    """Normalize 'testFuzz_foo(address)' -> 'testFuzz_foo'."""
    return full_name.split("(", 1)[0].strip()


def _extract_first_test_name(test_code: str) -> Optional[str]:
    """Extract the primary obligation/test function name from Solidity test code."""
    if not test_code:
        return None
    match = re.search(r"function\s+(test(?:Fuzz)?_obligation_[A-Za-z0-9_]+)\s*\(", test_code)
    if match:
        return match.group(1)
    match = re.search(r"function\s+(test[A-Za-z0-9_]*)\s*\(", test_code)
    return match.group(1) if match else None


def _rewrite_target_import(test_code: str, target_filename: str, vendor_rel_path: str) -> str:
    """Rewrite any import ending with '<target_filename>' to a relative vendored import."""
    escaped = re.escape(target_filename)
    pattern = re.compile(rf'import\s+(?:[^;"\']+\s+from\s+)?["\'][^"\']*{escaped}["\']\s*;')
    replacement = f'import "{vendor_rel_path}";'
    updated, count = pattern.subn(replacement, test_code)
    if count > 0:
        return updated
    return test_code


def _is_stub_test(test_code: str) -> bool:
    """Reject placeholder stub tests that trivially assert true."""
    compact = re.sub(r"\s+", "", test_code or "").lower()
    return "asserttrue(true" in compact


def _evaluate_replay_json(
    json_data: Optional[Dict[str, Any]],
    returncode: int,
    expected_test_name: Optional[str] = None,
    expected_assertion: Optional[str] = None,
) -> Tuple[bool, str]:
    """
    Strictly evaluate ``forge test --json`` replay output (Rule B + Paper §6).

    Returns ``(True, reason)`` ONLY when:
      - JSON is valid and contains no contract-level or setUp errors.
      - At least one test ran and FAILED (a passing test returns False).
      - If ``expected_test_name`` is given, that specific test failed.
      - If ``expected_assertion`` is given, that failure's reason contains it.
    """
    if json_data is None:
        return False, f"Unparseable forge JSON output (exit code {returncode})"

    total_tests = 0
    failed_tests: List[Tuple[str, str]] = []
    setup_errors: List[str] = []

    for _contract_key, contract_data in json_data.items():
        if not isinstance(contract_data, dict):
            continue
        if contract_data.get("error"):
            setup_errors.append(str(contract_data["error"]))

        test_results = contract_data.get("test_results", {})
        if not isinstance(test_results, dict):
            continue
        for test_name, test_data in test_results.items():
            if not isinstance(test_data, dict):
                continue
            total_tests += 1
            status = test_data.get("status")
            reason = str(test_data.get("reason") or "")
            is_failed = False

            if isinstance(status, str) and status.lower() in ("failure", "failed"):
                is_failed = True
            elif isinstance(status, dict) and ("Failure" in status or "failed" in status):
                is_failed = True
                if not reason and isinstance(status.get("Failure"), str):
                    reason = status["Failure"]

            if is_failed:
                rl = reason.lower()
                if "setup failed" in rl or "revert: setup" in rl:
                    setup_errors.append(f"{test_name}: {reason}")
                else:
                    failed_tests.append((test_name, reason))

    if setup_errors:
        return False, f"HARNESS_ERROR during replay setUp: {'; '.join(setup_errors)}"

    if total_tests == 0:
        return False, f"No tests executed during replay (exit code {returncode})"

    if not failed_tests:
        return False, "Replay test PASSED (no violation reproduced)"

    if expected_test_name:
        exp_base = _base_test_name(expected_test_name)
        matching = [pair for pair in failed_tests if _base_test_name(pair[0]) == exp_base]
        if not matching:
            got_names = ", ".join(p[0] for p in failed_tests)
            return False, (
                f"Expected failing test '{expected_test_name}', but failed test(s) were: {got_names}"
            )
        candidates = matching
    else:
        candidates = failed_tests

    if expected_assertion:
        exp_lc = expected_assertion.lower().strip()
        assert_matches = [pair for pair in candidates if exp_lc in pair[1].lower()]
        if not assert_matches:
            got_reasons = "; ".join(f"{n}: {r}" for n, r in candidates)
            return False, (
                f"Expected assertion '{expected_assertion}' did not fail; got: {got_reasons}"
            )
        return True, f"Verified VIOLATED on {assert_matches[0][0]}: {assert_matches[0][1]}"

    return True, f"Verified VIOLATED on {candidates[0][0]}: {candidates[0][1]}"


def _hex_reduction_candidates(value: str) -> List[str]:
    """Generate strictly shorter, valid even-length hex reductions for delta debugging."""
    if not isinstance(value, str) or not value.startswith("0x"):
        return []
    body = value[2:]
    if len(body) == 0 or len(body) % 2 != 0:
        return []
    byte_len = len(body) // 2
    candidates: List[str] = ["0x"]
    if byte_len >= 2:
        half_chars = (byte_len // 2) * 2
        left = "0x" + body[:half_chars]
        right = "0x" + body[half_chars:]
        if left not in candidates and len(left) < len(value):
            candidates.append(left)
        if right not in candidates and len(right) < len(value):
            candidates.append(right)
    return candidates


def _int_reduction_candidates(value: Any) -> List[Any]:
    """Generate numeric reductions (0, halved) preserving representation style."""
    if isinstance(value, bool):
        return []
    if isinstance(value, int):
        if value <= 0:
            return []
        cands: List[Any] = [0]
        half = value // 2
        if half > 0:
            cands.append(half)
        return cands
    if isinstance(value, str):
        v = value.strip()
        if v.startswith("0x"):
            try:
                num = int(v, 16)
            except ValueError:
                return []
            if num <= 0:
                return []
            cands = ["0x0"]
            if num // 2 > 0:
                cands.append(hex(num // 2))
            return cands
        if v.isdigit():
            num = int(v)
            if num <= 0:
                return []
            cands = ["0"]
            if num // 2 > 0:
                cands.append(str(num // 2))
            return cands
    return []


class ReportEngine:
    """
    Evidence-backed reporting engine enforcing:
      - Step G1: Isolated, credential-free ``CheckWitness`` replay requiring
        the exact expected assertion to fail.
      - Step G2: Self-contained vendored reproduction scripts with full
        binding/source/version metadata headers (never stub ``assertTrue(true)``).
      - Step G3: Bounded delta-debugging minimization where every reduction is
        accepted ONLY if the reduced witness still fails the same assertion.
    """

    def __init__(
        self,
        repro_dir: str = "contracts/test/reproductions",
        forge_path: Optional[str] = None,
        project_root: Optional[str] = None,
        max_minimize_reruns: int = 20,
        replay_timeout: int = 60,
    ):
        self.repro_dir = repro_dir
        self.vendor_dir = os.path.join(self.repro_dir, "vendor")
        os.makedirs(self.repro_dir, exist_ok=True)
        self.project_root = os.path.abspath(project_root or ".")
        self.forge_path = forge_path if forge_path is not None else _find_forge()
        self.max_minimize_reruns = max_minimize_reruns
        self.replay_timeout = replay_timeout
        self.last_replay_reason: str = ""

    def generate_report(
        self,
        property: Property,
        binding: PropertyBinding,
        facts: ContractFacts,
        witness: Witness,
    ) -> Optional[SecurityReport]:
        """
        Enforces Paper §6 reporting condition: replay witness independently in an
        isolated credential-free environment, minimize via verified delta debugging,
        emit self-contained vendored reproduction script, and build SecurityReport.
        """
        # 1. Step G1: Independent isolated replay verification
        if not self.check_witness(witness, facts):
            return None

        # 2. Step G3: Verified delta-debugging minimization (never blind truncation)
        minimized_witness = self.minimize_witness(witness, facts)

        # 3. Step G2: Self-contained vendored reproduction script (.t.sol)
        repro_path = self._write_reproduction_script(property, binding, facts, minimized_witness)
        if not repro_path:
            return None

        # 4. Construct SecurityReport (no silently ignored extra kwargs)
        return SecurityReport(
            report_id=f"REPORT-{uuid.uuid4().hex[:8]}",
            contract_name=facts.contract_name,
            property=property,
            bindings=binding,
            retrieved_sources=list(property.source_chunk_ids),
            witness=minimized_witness,
            reproduction_script_path=repro_path,
            timestamp=datetime.now(timezone.utc).isoformat(),
        )

    def check_witness(
        self,
        witness: Witness,
        facts: ContractFacts,
        expected_test_name: Optional[str] = None,
        expected_assertion: Optional[str] = None,
    ) -> bool:
        """
        Step G1: CheckWitness(w, c) — replay witness in an isolated temp workspace
        containing only the target source, repro test, foundry.toml, and lib/,
        with API keys stripped and ``specguard`` not importable.

        Returns True ONLY when the run reports VIOLATED on the specific expected
        test and assertion. Fails closed (False) on missing forge, missing source,
        stub tests, passing tests, setUp reverts, compile errors, or wrong assertions.
        """
        if not witness or not witness.is_valid:
            self.last_replay_reason = "Witness missing or marked invalid"
            return False

        if "fabricated" in str(witness.user_op_json.get("raw_failure", "")).lower():
            self.last_replay_reason = "Rejected fabricated witness marker"
            return False

        test_code = witness.reproducible_test_code or ""
        if not test_code.strip():
            self.last_replay_reason = "Witness contains no reproducible Solidity test code"
            return False

        if _is_stub_test(test_code):
            self.last_replay_reason = "Rejected stub test containing assertTrue(true)"
            return False

        source_path = facts.source_path
        if not source_path or not os.path.exists(source_path):
            self.last_replay_reason = f"Target source not found: {source_path}"
            return False

        if not self.forge_path:
            self.last_replay_reason = "'forge' binary not found; cannot execute isolated replay"
            return False

        target_test_fn = (
            expected_test_name
            or witness.expected_test_name
            or _extract_first_test_name(test_code)
        )
        target_assertion = expected_assertion or witness.expected_assertion

        ok, reason = self._run_isolated_replay(
            test_code=test_code,
            source_path=source_path,
            expected_test_name=target_test_fn,
            expected_assertion=target_assertion,
        )
        self.last_replay_reason = reason
        return ok

    def _run_isolated_replay(
        self,
        test_code: str,
        source_path: str,
        expected_test_name: Optional[str],
        expected_assertion: Optional[str],
    ) -> Tuple[bool, str]:
        """
        Copy ONLY target source, repro test, foundry.toml, and lib/ into a temp
        directory and execute ``forge test --json --match-test`` with scrubbed env.
        """
        tmp_dir = tempfile.mkdtemp(prefix="specguard_replay_")
        try:
            # 1. Copy foundry.toml
            src_toml = os.path.join(self.project_root, "foundry.toml")
            if os.path.exists(src_toml):
                shutil.copy2(src_toml, os.path.join(tmp_dir, "foundry.toml"))
            else:
                with open(os.path.join(tmp_dir, "foundry.toml"), "w", encoding="utf-8") as f:
                    f.write(
                        '[profile.default]\n'
                        'src = "contracts/src"\n'
                        'test = "contracts/test"\n'
                        'out = "out"\n'
                        'libs = ["lib"]\n'
                        'solc_version = "0.8.23"\n'
                    )

            # 2. Copy lib/
            src_lib = os.path.join(self.project_root, "lib")
            if os.path.isdir(src_lib):
                shutil.copytree(
                    src_lib,
                    os.path.join(tmp_dir, "lib"),
                    ignore=shutil.ignore_patterns(".git"),
                    ignore_dangling_symlinks=True,
                )

            # 3. Copy ONLY the target source file (vendored beside the repro test)
            repro_subdir = os.path.join(tmp_dir, "contracts", "test", "reproductions")
            vendor_subdir = os.path.join(repro_subdir, "vendor")
            os.makedirs(vendor_subdir, exist_ok=True)
            target_filename = os.path.basename(source_path)
            shutil.copy2(source_path, os.path.join(vendor_subdir, target_filename))

            # 4. Write the reproduction test with rewritten relative import
            vendored_test_code = _rewrite_target_import(
                test_code, target_filename, f"./vendor/{target_filename}"
            )
            test_path = os.path.join(repro_subdir, "Repro_IsolatedReplay.t.sol")
            with open(test_path, "w", encoding="utf-8") as f:
                f.write(vendored_test_code)

            # 5. Build command + scrubbed env (no API keys, no PYTHONPATH/specguard)
            cmd = [self.forge_path, "test", "--json", "--match-path", "contracts/test/reproductions/Repro_IsolatedReplay.t.sol"]
            if expected_test_name:
                cmd.extend(["--match-test", _base_test_name(expected_test_name)])

            clean_env = _build_clean_env()
            result = subprocess.run(
                cmd,
                capture_output=True,
                encoding="utf-8",
                errors="replace",
                cwd=tmp_dir,
                env=clean_env,
                timeout=self.replay_timeout,
            )
            json_data = _extract_json(result.stdout or "")
            return _evaluate_replay_json(
                json_data=json_data,
                returncode=result.returncode,
                expected_test_name=expected_test_name,
                expected_assertion=expected_assertion,
            )
        except subprocess.TimeoutExpired:
            return False, f"TIMEOUT during isolated replay after {self.replay_timeout}s"
        except Exception as exc:
            return False, f"HARNESS_ERROR during isolated replay: {exc}"
        finally:
            shutil.rmtree(tmp_dir, ignore_errors=True)

    def minimize_witness(
        self,
        witness: Witness,
        facts: ContractFacts,
        max_reruns: Optional[int] = None,
    ) -> Witness:
        """
        Step G3: Bounded delta-debugging minimization over callData,
        paymasterAndData, nonce, gas fields, initCode, and signature.

        NEVER blindly truncates hex strings. Every candidate reduction is
        accepted ONLY if ``check_witness`` confirms the reduced witness still
        fails on the exact same expected test and assertion.
        If replay is unavailable or no reduction reproduces, returns the
        original witness untouched with ``minimized=False``.
        """
        budget = self.max_minimize_reruns if max_reruns is None else max_reruns
        current = witness.model_copy(deep=True)
        user_op = current.user_op_json

        reducible_fields = [
            f for f in (_REDUCIBLE_HEX_FIELDS + _REDUCIBLE_INT_FIELDS) if f in user_op
        ]
        if not reducible_fields:
            user_op["minimized"] = False
            user_op["minimization_status"] = "unminimized_no_reducible_fields"
            user_op["minimization_reruns"] = 0
            return current

        # Fail safe: without forge / replay capability, ship unminimised honestly.
        if not self.forge_path or not facts.source_path or not os.path.exists(facts.source_path):
            user_op["minimized"] = False
            user_op["minimization_status"] = "unminimized_replay_unavailable"
            user_op["minimization_reruns"] = 0
            return current

        reruns = 0
        reduced_any = False
        budget_exhausted = False

        for field in reducible_fields:
            if reruns >= budget:
                budget_exhausted = True
                break

            original_val = current.user_op_json[field]
            if field in _REDUCIBLE_HEX_FIELDS:
                candidates = _hex_reduction_candidates(original_val)
            else:
                candidates = _int_reduction_candidates(original_val)

            for cand_val in candidates:
                if reruns >= budget:
                    budget_exhausted = True
                    break

                trial = current.model_copy(deep=True)
                trial.user_op_json[field] = cand_val
                # Reflect the reduced literal in the Solidity harness if present verbatim
                if (
                    isinstance(original_val, str)
                    and len(original_val) >= 4
                    and original_val in trial.reproducible_test_code
                    and isinstance(cand_val, str)
                ):
                    trial.reproducible_test_code = trial.reproducible_test_code.replace(
                        original_val, cand_val
                    )

                reruns += 1
                if self.check_witness(
                    trial,
                    facts,
                    expected_test_name=witness.expected_test_name,
                    expected_assertion=witness.expected_assertion,
                ):
                    current = trial
                    reduced_any = True
                    break

        current.user_op_json["minimized"] = reduced_any
        current.user_op_json["minimization_reruns"] = reruns
        if reduced_any:
            current.user_op_json["minimization_status"] = "minimized"
        elif budget_exhausted:
            current.user_op_json["minimization_status"] = "unminimized_budget_exhausted"
        else:
            current.user_op_json["minimization_status"] = "unminimized_no_reduction"
        return current

    def _write_reproduction_script(
        self,
        property: Property,
        binding: PropertyBinding,
        facts: ContractFacts,
        witness: Witness,
    ) -> Optional[str]:
        """
        Step G2: Emit a self-contained reproduction script with:
          - Target source vendored under ``<repro_dir>/vendor/<Target>.sol``
          - Relative import rewritten to ``./vendor/<Target>.sol``
          - Metadata header (property, bound symbols, cited sources, EntryPoint version)
        Refuses to emit empty or stub ``assertTrue(true)`` scripts.
        """
        test_code = witness.reproducible_test_code or ""
        if not test_code.strip() or _is_stub_test(test_code):
            return None

        clean_id = re.sub(r"[^a-zA-Z0-9_]", "_", property.property_id)
        repro_filename = f"Repro_{facts.contract_name}_{clean_id}.t.sol"
        repro_path = os.path.join(self.repro_dir, repro_filename)

        os.makedirs(self.vendor_dir, exist_ok=True)
        target_filename = os.path.basename(facts.source_path) if facts.source_path else f"{facts.contract_name}.sol"
        vendored_source_path = os.path.join(self.vendor_dir, target_filename)
        if facts.source_path and os.path.exists(facts.source_path):
            shutil.copy2(facts.source_path, vendored_source_path)

        rewritten_code = _rewrite_target_import(
            test_code, target_filename, f"./vendor/{target_filename}"
        )

        # Build auditable metadata header
        version = binding.protocol_version or facts.protocol_version
        bound_parts = []
        for sym, sb in sorted(binding.symbol_bindings.items()):
            bound_parts.append(f"{sym}={sb.resolved_to} ({sb.status.value})")
        bound_summary = ", ".join(bound_parts) if bound_parts else (
            f"validator={binding.validator_function}" if binding.validator_function else "none"
        )
        sources_summary = ", ".join(property.source_chunk_ids) if property.source_chunk_ids else "none"
        min_status = witness.user_op_json.get("minimization_status", "unminimized")

        header_lines = [
            "// ============================================================================",
            "// SpecGuard-AA Standalone Witness Reproduction Script (Step G2)",
            "// This test MUST FAIL when run standalone via `forge test`.",
            f"// Property ID        : {property.property_id} [{property.template_type.value}]",
            f"// Precondition       : {property.precondition}",
            f"// Required Condition : {property.required_condition}",
            f"// Target Contract    : {facts.contract_name}",
            f"// Vendored Source    : ./vendor/{target_filename}",
            f"// EntryPoint Version : {version.value}",
            f"// Execution Interface: {binding.execution_interface.value}",
        ]
        if binding.path_id:
            header_lines.append(f"// Acceptance Path    : {binding.path_id}")
        header_lines.extend(
            [
                f"// Bound Symbols      : {bound_summary}",
                f"// Cited Sources      : {sources_summary}",
                f"// Backend            : {witness.backend}",
                f"// Expected Test      : {witness.expected_test_name or 'unspecified'}",
                f"// Expected Assertion : {witness.expected_assertion or 'unspecified'}",
                f"// Minimization       : {min_status}",
                "// ============================================================================",
            ]
        )

        final_code = "\n".join(header_lines) + "\n\n" + rewritten_code
        with open(repro_path, "w", encoding="utf-8") as f:
            f.write(final_code)

        return repro_path
