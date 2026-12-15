"""Pytest checks for HolyCheck Detector.

Samples that are not present are skipped so the suite can run in a clean
checkout.
"""

from __future__ import annotations

import json
import sys
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

from analyzer.config import Config  # noqa: E402
from analyzer.hotkey_analyzer import decode_hotkey  # noqa: E402
from main import analyze_file  # noqa: E402
from reports.report import results_to_payload  # noqa: E402

ORIGINAL = ROOT / "samples" / "HolyCheck_1_original.exe"
MODIFIED_CANDIDATES = (
    ROOT / "samples" / "HolyCheck_2_modified.exe",
    Path(r"C:\test\exefiles\HolyCheck (2).exe"),
)
NOTEPAD = Path(r"C:\Windows\System32\notepad.exe")


def _require_modified() -> Path:
    for candidate in MODIFIED_CANDIDATES:
        if candidate.exists():
            return candidate
    pytest.skip("modified HolyCheck sample is not available")


def _require(path: Path) -> Path:
    if not path.exists():
        pytest.skip(f"sample not available: {path}")
    return path


def test_modified_sample_matches() -> None:
    result = analyze_file(str(_require_modified()), Config())
    assert result.verdict.verdict == "MATCH"
    assert result.verdict.score >= result.verdict.threshold_match or result.verdict.score > 6
    families = result.verdict.score_breakdown
    assert families["loader_core"] >= 2.0
    assert families["hotkey_core"] >= 2.0
    assert families["handoff"] >= 1.0
    hotkey = result.context.hotkey_analysis
    assert hotkey is not None
    assert hotkey.hotkey_name == "Shift+R"


def test_original_sample_is_not_match() -> None:
    result = analyze_file(str(_require(ORIGINAL)), Config())
    assert result.verdict.verdict != "MATCH"


def test_legitimate_hotkey_application_is_not_match() -> None:
    sample = ROOT / "corpus" / "hotkey_everything.exe"
    if not sample.exists():
        pytest.skip("hotkey_everything.exe corpus sample is not available")
    result = analyze_file(str(sample), Config(use_cache=False))
    assert result.verdict.verdict != "MATCH"
    hotkey = result.context.hotkey_analysis
    assert hotkey is not None
    assert hotkey.register_hotkey_call is False
    assert hotkey.resolved_hotkey_call is False
    assert hotkey.hotkey_core is False


def test_normal_executable_is_not_match() -> None:
    result = analyze_file(str(_require(NOTEPAD)), Config())
    assert result.verdict.verdict != "MATCH"


def test_decode_hotkey() -> None:
    assert decode_hotkey(0x4004, 0x52) == "Shift+R"
    assert decode_hotkey(0x0003, 0x41) == "Ctrl+Alt+A"
    assert decode_hotkey(0x0000, 0x70) == "F1"


def test_non_pe_file_is_unknown(tmp_path: Path) -> None:
    target = tmp_path / "random.bin"
    target.write_bytes(b"not a pe file" * 64)
    result = analyze_file(str(target), Config())
    assert result.verdict.verdict == "UNKNOWN"


def test_disabled_signatures_do_not_break_match() -> None:
    config = Config()
    config.enable_signatures = False
    result = analyze_file(str(_require_modified()), config)
    assert result.verdict.verdict == "MATCH"


def test_disabled_core_modules_make_benign_unknown() -> None:
    config = Config()
    config.enable_loader = False
    config.enable_hotkey = False
    config.enable_control_flow = False
    result = analyze_file(str(_require(NOTEPAD)), config)
    assert result.verdict.verdict == "UNKNOWN"


def test_json_payload_is_serialisable() -> None:
    result = analyze_file(str(_require(ORIGINAL)), Config())
    payload = results_to_payload([result])
    text = json.dumps(payload)
    assert "HolyCheck Detector" in text
    assert payload["results"][0]["verdict"]["verdict"] in {
        "CLEAN",
        "UNKNOWN",
        "SUSPICIOUS",
        "MATCH",
    }
    # Every finding must expose a location field.
    for finding in payload["results"][0]["findings"]:
        assert "rva_hex" in finding
        assert "file_offset_hex" in finding
        assert finding["severity"] in {"INFO", "WEAK", "STRONG", "MATCH"}
