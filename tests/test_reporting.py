# SPDX-License-Identifier: MIT
"""
Tests for Phase G — Evidence Gate:
  - Step G1: Real isolated replay (check_witness rejects passing tests, wrong
    assertions, stub tests, setUp reverts, unparseable JSON, and missing forge;
    strips API keys and PYTHONPATH).
  - Step G2: Self-contained vendored reproduction scripts with metadata header
    and relative imports (refuses stub assertTrue(true)).
  - Step G3: Verified delta-debugging minimization (never blindly truncates hex;
    accepts reductions only when replay still fails the same assertion; ships
    unminimised honestly when replay is unavailable).
"""

import json
import os
import subprocess
from unittest.mock import patch

from specguard.models import (
    BindKind,
    BindStatus,
    ContractFacts,
    ExecutionInterface,
    Property,
    PropertyBinding,
    PropertyType,
    ProtocolVersion,
    Role,
    SymbolBinding,
    Witness,
)
from specguard.reporting.reporter import (
    ReportEngine,
    _build_clean_env,
    _evaluate_replay_json,
    _hex_reduction_candidates,
    _int_reduction_candidates,
    _rewrite_target_import,
)

SESSION_SOL = os.path.join("contracts", "src", "worked_examples", "SessionAccount.sol")

REAL_TEST_CODE = """// SPDX-License-Identifier: MIT
pragma solidity ^0.8.23;
import "forge-std/Test.sol";
import "../../src/worked_examples/SessionAccount.sol";

contract Test_PROP_SES_001 is Test {
    function testFuzz_obligation_PROP_SES_001(address target) public {
        assertFalse(true, "VIOLATION [PROP-SES-001]: accepted unauthorized target");
    }
}
"""


def _make_facts() -> ContractFacts:
    return ContractFacts(
        contract_name="SessionAccount",
        source_path=SESSION_SOL,
        roles=[Role.ACCOUNT],
        protocol_version=ProtocolVersion.V0_7,
    )


def _make_prop() -> Property:
    return Property(
        property_id="PROP-SES-001",
        template_type=PropertyType.SESSION,
        target_role=Role.ACCOUNT,
        precondition="signedBy(op, K)",
        required_condition="permittedTarget(op, K)",
        source_chunk_ids=["ERC4337-ACC-002"],
    )


def _make_binding() -> PropertyBinding:
    return PropertyBinding(
        validator_function="validateUserOp",
        key_mapping="sessionKey",
        target_policy_mapping="allowedTarget",
        protocol_version=ProtocolVersion.V0_7,
        execution_interface=ExecutionInterface.CLASSIC,
        path_id="path_0_session",
        status=BindStatus.RESOLVED,
        symbol_bindings={
            "sessionKey": SymbolBinding(
                symbol="sessionKey",
                resolved_to="sessionKey",
                kind=BindKind.STATE_VAR,
                status=BindStatus.RESOLVED,
            ),
            "allowedTarget": SymbolBinding(
                symbol="allowedTarget",
                resolved_to="allowedTarget",
                kind=BindKind.STATE_VAR,
                status=BindStatus.RESOLVED,
            ),
        },
    )


def _make_witness(test_code: str = REAL_TEST_CODE, user_op_json=None) -> Witness:
    return Witness(
        backend="FoundryFuzz",
        reproducible_test_code=test_code,
        user_op_json=user_op_json if user_op_json is not None else {"callData": "0x1234567890abcdef"},
        trace_events=["VIOLATION [PROP-SES-001]"],
        is_valid=True,
        expected_test_name="testFuzz_obligation_PROP_SES_001",
        expected_assertion="VIOLATION [PROP-SES-001]",
    )


# ---------------------------------------------------------------------------
# Step G1 — Real Isolated Replay
# ---------------------------------------------------------------------------


def test_g1_passing_witness_rejected_by_check_witness(tmp_path):
    """Step G1 required test: a witness whose test PASSES must return False."""
    engine = ReportEngine(repro_dir=str(tmp_path / "repro"), forge_path="forge")
    passing_json = {
        "contracts/test/reproductions/Repro_IsolatedReplay.t.sol:Test_PROP_SES_001": {
            "test_results": {
                "testFuzz_obligation_PROP_SES_001(address)": {
                    "status": "Success",
                    "reason": None,
                }
            }
        }
    }
    fake_proc = subprocess.CompletedProcess(
        args=["forge", "test"], returncode=0, stdout=json.dumps(passing_json), stderr=""
    )
    with patch("specguard.reporting.reporter.subprocess.run", return_value=fake_proc):
        assert engine.check_witness(_make_witness(), _make_facts()) is False
    assert "PASSED" in engine.last_replay_reason


def test_g1_expected_assertion_failure_accepted(tmp_path):
    """Isolated replay succeeds ONLY when expected test fails with expected assertion."""
    engine = ReportEngine(repro_dir=str(tmp_path / "repro"), forge_path="forge")
    violated_json = {
        "contracts/test/reproductions/Repro_IsolatedReplay.t.sol:Test_PROP_SES_001": {
            "test_results": {
                "testFuzz_obligation_PROP_SES_001(address)": {
                    "status": "Failure",
                    "reason": "VIOLATION [PROP-SES-001]: accepted unauthorized target",
                }
            }
        }
    }
    fake_proc = subprocess.CompletedProcess(
        args=["forge", "test"], returncode=1, stdout=json.dumps(violated_json), stderr=""
    )
    captured_kwargs = {}

    def _capture_run(cmd, **kwargs):
        captured_kwargs["cmd"] = cmd
        captured_kwargs["env"] = kwargs.get("env", {})
        captured_kwargs["cwd"] = kwargs.get("cwd", "")
        return fake_proc

    with patch.dict(os.environ, {"OPENAI_API_KEY": "sk-secret", "ANTHROPIC_API_KEY": "sk-ant", "PYTHONPATH": "/repo"}):
        with patch("specguard.reporting.reporter.subprocess.run", side_effect=_capture_run):
            assert engine.check_witness(_make_witness(), _make_facts()) is True

    # Verify credential stripping, PYTHONPATH removal, and isolated temp cwd
    env = captured_kwargs["env"]
    assert "OPENAI_API_KEY" not in env
    assert "ANTHROPIC_API_KEY" not in env
    assert "PYTHONPATH" not in env
    assert env.get("SPECGUARD_DISABLE_LLM") == "1"
    assert os.path.abspath(captured_kwargs["cwd"]) != os.path.abspath(".")


def test_g1_wrong_assertion_or_setup_revert_rejected():
    """Wrong assertion, wrong test name, setUp revert, or unparseable JSON must all return False."""
    wrong_assertion = {
        "C:T": {
            "test_results": {
                "testFuzz_obligation_PROP_SES_001(address)": {
                    "status": "Failure",
                    "reason": "panic: arithmetic underflow or overflow (0x11)",
                }
            }
        }
    }
    ok, _ = _evaluate_replay_json(
        wrong_assertion, 1, "testFuzz_obligation_PROP_SES_001", "VIOLATION [PROP-SES-001]"
    )
    assert ok is False

    setup_revert = {
        "C:T": {
            "test_results": {
                "testFuzz_obligation_PROP_SES_001(address)": {
                    "status": "Failure",
                    "reason": "Setup failed: EvmError: Revert",
                }
            }
        }
    }
    ok, _ = _evaluate_replay_json(setup_revert, 1, "testFuzz_obligation_PROP_SES_001", None)
    assert ok is False

    wrong_test = {
        "C:T": {
            "test_results": {
                "test_unrelated()": {
                    "status": "Failure",
                    "reason": "VIOLATION [PROP-SES-001]",
                }
            }
        }
    }
    ok, _ = _evaluate_replay_json(
        wrong_test, 1, "testFuzz_obligation_PROP_SES_001", "VIOLATION [PROP-SES-001]"
    )
    assert ok is False

    ok, _ = _evaluate_replay_json(None, 1, "testFuzz_obligation_PROP_SES_001", None)
    assert ok is False


def test_g1_fabricated_and_stub_witness_rejected(tmp_path):
    """Fabricated, invalid, and stub assertTrue(true) witnesses are rejected."""
    engine = ReportEngine(repro_dir=str(tmp_path / "repro"), forge_path="forge")

    fake = _make_witness()
    fake.user_op_json = {"raw_failure": "Fabricated fake failure"}
    fake.is_valid = False
    assert engine.check_witness(fake, _make_facts()) is False

    stub = _make_witness(
        test_code='contract T { function test_x() public { assertTrue(true, "Witness successfully replayed"); } }'
    )
    assert engine.check_witness(stub, _make_facts()) is False


def test_g1_missing_forge_fails_closed(tmp_path):
    """Without forge, check_witness MUST return False (never silently return True)."""
    engine = ReportEngine(repro_dir=str(tmp_path / "repro"), forge_path=None)
    # Bypass shutil.which fallback by explicitly clearing forge_path
    engine.forge_path = None
    assert engine.check_witness(_make_witness(), _make_facts()) is False
    assert engine.generate_report(_make_prop(), _make_binding(), _make_facts(), _make_witness()) is None


def test_g1_clean_env_strips_custom_api_keys():
    env = _build_clean_env(
        {
            "PATH": "/usr/bin",
            "OPENAI_API_KEY": "x",
            "MY_CUSTOM_API_KEY": "y",
            "FOO_SECRET_KEY": "z",
            "PYTHONPATH": "/some/path",
        }
    )
    assert "PATH" in env
    assert "OPENAI_API_KEY" not in env
    assert "MY_CUSTOM_API_KEY" not in env
    assert "FOO_SECRET_KEY" not in env
    assert "PYTHONPATH" not in env
    assert env["SPECGUARD_DISABLE_LLM"] == "1"


# ---------------------------------------------------------------------------
# Step G2 — Self-Contained Vendored Reproduction Scripts
# ---------------------------------------------------------------------------


def test_g2_reproduction_script_vendors_source_and_metadata_header(tmp_path):
    """Emitted repro script vendors target source, rewrites import, and includes full header."""
    repro_dir = tmp_path / "repro"
    engine = ReportEngine(repro_dir=str(repro_dir), forge_path="forge")

    violated_json = {
        "contracts/test/reproductions/Repro_IsolatedReplay.t.sol:Test_PROP_SES_001": {
            "test_results": {
                "testFuzz_obligation_PROP_SES_001(address)": {
                    "status": "Failure",
                    "reason": "VIOLATION [PROP-SES-001]: accepted unauthorized target",
                }
            }
        }
    }
    fake_proc = subprocess.CompletedProcess(
        args=["forge", "test"], returncode=1, stdout=json.dumps(violated_json), stderr=""
    )
    with patch("specguard.reporting.reporter.subprocess.run", return_value=fake_proc):
        report = engine.generate_report(_make_prop(), _make_binding(), _make_facts(), _make_witness())

    assert report is not None
    assert report.reproduction_script_path is not None
    assert os.path.exists(report.reproduction_script_path)
    assert os.path.exists(repro_dir / "vendor" / "SessionAccount.sol")

    with open(report.reproduction_script_path, "r", encoding="utf-8") as f:
        code = f.read()

    assert 'import "./vendor/SessionAccount.sol";' in code
    assert "assertTrue(true" not in code
    assert "Property ID        : PROP-SES-001 [SESSION]" in code
    assert "EntryPoint Version : 0.7" in code
    assert "Cited Sources      : ERC4337-ACC-002" in code
    assert "allowedTarget=allowedTarget (RESOLVED)" in code
    assert "sessionKey=sessionKey (RESOLVED)" in code


def test_g2_rewrite_target_import():
    src = 'import "../../src/worked_examples/SessionAccount.sol";'
    assert _rewrite_target_import(src, "SessionAccount.sol", "./vendor/SessionAccount.sol") == (
        'import "./vendor/SessionAccount.sol";'
    )


# ---------------------------------------------------------------------------
# Step G3 — Verified Delta-Debugging Minimization (No Blind Truncation)
# ---------------------------------------------------------------------------


def test_g3_minimize_witness_never_truncates_without_replay(tmp_path):
    """When replay is unavailable, witness is returned UNMODIFIED with minimized=False."""
    engine = ReportEngine(repro_dir=str(tmp_path / "repro"), forge_path=None)
    engine.forge_path = None
    orig_cd = "0x1234567890abcdef1234567890abcdef"
    witness = _make_witness(user_op_json={"callData": orig_cd, "nonce": 42})

    min_w = engine.minimize_witness(witness, _make_facts())
    assert min_w.user_op_json["callData"] == orig_cd
    assert min_w.user_op_json["nonce"] == 42
    assert min_w.user_op_json["minimized"] is False
    assert min_w.user_op_json["minimization_status"] == "unminimized_replay_unavailable"


def test_g3_minimize_witness_accepts_only_verified_reductions(tmp_path):
    """Delta debugging accepts reductions ONLY when check_witness returns True."""
    engine = ReportEngine(repro_dir=str(tmp_path / "repro"), forge_path="forge", max_minimize_reruns=10)
    witness = _make_witness(
        user_op_json={
            "callData": "0x11223344",
            "nonce": 10,
            "signature": "0xaabbccdd",
        }
    )

    def _fake_check(trial_w, facts, expected_test_name=None, expected_assertion=None):
        # Simulate: callData cannot be emptied (needed for bug), nonce CAN be zeroed, signature cannot
        return trial_w.user_op_json["callData"] == "0x11223344" and trial_w.user_op_json["signature"] == "0xaabbccdd"

    with patch.object(engine, "check_witness", side_effect=_fake_check):
        min_w = engine.minimize_witness(witness, _make_facts())

    assert min_w.user_op_json["callData"] == "0x11223344"  # preserved!
    assert min_w.user_op_json["signature"] == "0xaabbccdd"  # preserved!
    assert min_w.user_op_json["nonce"] == 0                 # verified reduction!
    assert min_w.user_op_json["minimized"] is True
    assert min_w.user_op_json["minimization_status"] == "minimized"
    assert min_w.user_op_json["minimization_reruns"] <= 10


def test_g3_reduction_candidates_are_valid_even_hex_and_ints():
    cands = _hex_reduction_candidates("0x11223344")
    assert "0x" in cands
    assert all(c.startswith("0x") and (len(c) - 2) % 2 == 0 for c in cands)
    assert all(len(c) < len("0x11223344") for c in cands)
    assert _int_reduction_candidates(10) == [0, 5]
    assert _int_reduction_candidates("0x10") == ["0x0", "0x8"]
