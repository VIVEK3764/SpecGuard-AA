# SPDX-License-Identifier: MIT
"""Unit test verifying Task 3.2 resumable batch execution in scripts/run_batch.py."""

import importlib.util
import json
import sys
from pathlib import Path
from unittest.mock import patch

_RUN_BATCH_PATH = Path(__file__).resolve().parent.parent / "scripts" / "run_batch.py"
_SPEC = importlib.util.spec_from_file_location("run_batch", _RUN_BATCH_PATH)
run_batch = importlib.util.module_from_spec(_SPEC)
assert _SPEC and _SPEC.loader
_SPEC.loader.exec_module(run_batch)


def test_run_batch_writes_and_skips_completed_transcripts(tmp_path, monkeypatch):
    """Running twice skips all 5 completed contracts without re-invoking extraction/validation."""
    contracts = [str(tmp_path / f"Contract_{i}.sol") for i in range(6)]
    for c in contracts:
        Path(c).write_text("// dummy", encoding="utf-8")

    call_log = []

    def fake_run_contract(sol_path, retriever, synthesizer, binder, dispatcher, live):
        call_log.append(Path(sol_path).stem)
        return {
            "contract_name": Path(sol_path).stem,
            "source_path": sol_path,
            "protocol_version": "0.7",
            "roles": ["Account"],
            "mechanisms": [],
            "retrieved_chunk_count": 0,
            "synthesis_error": None,
            "properties": [],
            "wall_clock_s": 0.01,
        }

    out_dir = tmp_path / "runs"

    with (
        patch.object(run_batch, "load_corpus", return_value=[]),
        patch.object(run_batch, "HybridRetriever", return_value=object()),
        patch.object(run_batch, "PropertySynthesizer", return_value=object()),
        patch.object(run_batch, "NormalizerAndBinder", return_value=object()),
        patch.object(run_batch, "BackendDispatcher", return_value=object()),
        patch.object(run_batch, "_run_contract", side_effect=fake_run_contract),
    ):
        # First invocation: processes exactly batch-size=5 of 6
        monkeypatch.setattr(
            sys,
            "argv",
            [
                "run_batch.py",
                "--contracts",
                *contracts,
                "--config",
                "test_cfg",
                "--batch-size",
                "5",
                "--no-live",
                "--out-dir",
                str(out_dir),
            ],
        )
        assert run_batch.main() == 0
        assert len(call_log) == 5
        written = sorted((out_dir / "test_cfg").glob("*.json"))
        assert len(written) == 5
        data0 = json.loads(written[0].read_text(encoding="utf-8"))
        assert data0["config"] == "test_cfg"

        # Second invocation: skips first 5, processes only Contract_5
        call_log.clear()
        monkeypatch.setattr(
            sys,
            "argv",
            [
                "run_batch.py",
                "--contracts",
                *contracts,
                "--config",
                "test_cfg",
                "--batch-size",
                "5",
                "--no-live",
                "--out-dir",
                str(out_dir),
            ],
        )
        assert run_batch.main() == 0
        assert call_log == ["Contract_5"]
        assert len(list((out_dir / "test_cfg").glob("*.json"))) == 6

        # Third invocation: skips all 6, processes 0
        call_log.clear()
        assert run_batch.main() == 0
        assert call_log == []
