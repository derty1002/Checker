"""Performance, memory-release, cache and robustness tests.

These tests complement ``test_detection.py``.  They deliberately use small
files (or skip when a large corpus is not present) so the suite stays fast.
"""

from __future__ import annotations

import os
import shutil
import sys
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

from analyzer.cache import AnalysisCache, config_fingerprint, hash_file  # noqa: E402
from analyzer.config import Config  # noqa: E402
from analyzer.entropy_analyzer import find_low_entropy_islands  # noqa: E402
from analyzer.pe_parser import _read_sections  # noqa: E402
from main import analyze_file, analyze_path  # noqa: E402
from reports.report import ProgressReporter  # noqa: E402

ORIGINAL = ROOT / "samples" / "HolyCheck_1_original.exe"
MODIFIED_CANDIDATES = (
    ROOT / "samples" / "HolyCheck_2_modified.exe",
    Path(r"C:\test\exefiles\HolyCheck (2).exe"),
)
LARGE_PE = Path(r"C:\test\exefiles\Code.exe")
NOTEPAD = Path(r"C:\Windows\System32\notepad.exe")


def _require(path: Path) -> Path:
    if not path.exists():
        pytest.skip(f"sample not available: {path}")
    return path


def _modified_sample() -> Path | None:
    for candidate in MODIFIED_CANDIDATES:
        if candidate.exists():
            return candidate
    return None


def _copy_samples(directory: Path, count: int = 3) -> list[Path]:
    modified = _modified_sample()
    sources = [path for path in (modified, ORIGINAL) if path is not None and path.exists()]
    if not sources:
        pytest.skip("HolyCheck samples are not available")
    copied: list[Path] = []
    for index in range(count):
        source = sources[index % len(sources)]
        target = directory / f"sample_{index}_{source.name}"
        shutil.copyfile(source, target)
        copied.append(target)
    return copied


def test_corrupted_and_empty_files_are_unknown(tmp_path: Path) -> None:
    (tmp_path / "empty.exe").write_bytes(b"")
    (tmp_path / "garbage.exe").write_bytes(b"MZ" + b"A" * 4096)
    if NOTEPAD.exists():
        (tmp_path / "truncated.exe").write_bytes(NOTEPAD.read_bytes()[:200])

    config = Config()
    config.jobs = 1
    config.use_cache = False
    results = analyze_path(str(tmp_path), config)

    assert results
    assert all(result.verdict.verdict == "UNKNOWN" for result in results)
    assert all(result.context.analysis_incomplete for result in results)


def test_missing_file_returns_unknown() -> None:
    result = analyze_file(
        str(Path("does") / "not" / "exist.exe"), Config()
    )
    assert result.verdict.verdict == "UNKNOWN"
    assert result.context.analysis_incomplete
    assert result.context.errors


def test_parallel_matches_sequential(tmp_path: Path) -> None:
    _copy_samples(tmp_path, count=4)

    sequential_config = Config()
    sequential_config.jobs = 1
    sequential_config.use_cache = False
    sequential = analyze_path(str(tmp_path), sequential_config)

    parallel_config = Config()
    parallel_config.jobs = 2
    parallel_config.use_cache = False
    parallel = analyze_path(str(tmp_path), parallel_config)

    def signature(results):
        return {
            os.path.basename(result.pe.path): (
                result.verdict.verdict,
                round(result.verdict.score, 4),
            )
            for result in results
        }

    assert signature(sequential) == signature(parallel)
    scores = [result.verdict.score for result in parallel]
    assert scores == sorted(scores, reverse=True)


def test_analysis_releases_section_data() -> None:
    modified = _modified_sample()
    if modified is None:
        pytest.skip("modified HolyCheck sample is not available")
    result = analyze_file(str(modified), Config())
    assert result.verdict.verdict == "MATCH"
    assert all(section.data == b"" for section in result.pe.sections)
    assert result.pe.file_buffer is None
    assert result.pe.header_bytes == b""
    if result.context.cfg_analysis is not None:
        assert result.context.cfg_analysis.cfg is None
    # Small analysis objects needed by callers/tests must survive.
    assert result.context.hotkey_analysis is not None


def test_cache_roundtrip_and_hit(tmp_path: Path, monkeypatch) -> None:
    samples = tmp_path / "samples"
    samples.mkdir()
    _copy_samples(samples, count=2)
    cache_dir = tmp_path / "cache"

    config = Config()
    config.jobs = 1
    config.use_cache = True
    config.cache_dir = str(cache_dir)

    first = analyze_path(str(samples), config)
    assert first
    assert list(cache_dir.rglob("*.json"))

    # A cache hit must not invoke the analyser at all.
    def fail(*_args, **_kwargs):
        raise AssertionError("analyser was called for a cached file")

    monkeypatch.setattr("main._analyze_worker", fail)
    second = analyze_path(str(samples), config)

    def signature(results):
        return {
            os.path.basename(result.pe.path): (
                result.verdict.verdict,
                round(result.verdict.score, 4),
            )
            for result in results
        }

    assert signature(first) == signature(second)
    assert all(section.data == b"" for result in second for section in result.pe.sections)


def test_cache_fingerprint_changes_with_rules() -> None:
    first = Config()
    second = Config()
    second.threshold_match = first.threshold_match + 1.0
    assert config_fingerprint(first) != config_fingerprint(second)


def test_hash_file_matches_known_value(tmp_path: Path) -> None:
    import hashlib

    path = tmp_path / "data.bin"
    path.write_bytes(b"holycheck")
    sha256, md5, size = hash_file(path)
    assert size == 9
    assert sha256 == hashlib.sha256(b"holycheck").hexdigest()
    assert md5 == hashlib.md5(b"holycheck").hexdigest()


def test_many_sections_are_capped() -> None:
    # 100 section headers (40 bytes each), all zero.
    data = b"\x00" * (40 * 100)
    warnings: list[str] = []
    sections = _read_sections(data, 0, 100, warnings)
    assert len(sections) == 96
    assert any("96" in warning for warning in warnings)


def test_island_scan_finds_low_entropy_block_in_random_data() -> None:
    data = bytearray(os.urandom(2 * 1024 * 1024))
    offset = 1024 * 1024
    island = bytes([0x55, 0x48, 0x89, 0xE5, 0x48, 0x83, 0xEC, 0x20]) * 128
    data[offset : offset + len(island)] = island

    islands = find_low_entropy_islands(
        bytes(data), window=256, threshold=7.0, min_size=256
    )
    assert any(abs(item.offset - offset) < 512 for item in islands)


def test_large_pe_is_analysed_and_released() -> None:
    if not LARGE_PE.exists():
        pytest.skip(f"large sample not available: {LARGE_PE}")
    result = analyze_file(str(LARGE_PE), Config())
    assert result.verdict.verdict in {"CLEAN", "UNKNOWN", "SUSPICIOUS"}
    assert all(section.data == b"" for section in result.pe.sections)
    assert result.pe.file_buffer is None


def test_progress_reporter_is_safe() -> None:
    reporter = ProgressReporter(2, "folder", enabled=False)
    reporter.start()
    reporter.update(1, {"CLEAN": 1})
    reporter.finish({"CLEAN": 1})

    quiet = ProgressReporter(2, "folder", enabled=True)
    quiet.start()
    quiet.update(1, {"CLEAN": 1})
    quiet.finish({"CLEAN": 1})


def test_cache_entry_is_valid_json(tmp_path: Path) -> None:
    cache = AnalysisCache(tmp_path / "cache")
    cache.prepare(Config())
    result = analyze_file(str(_require(ORIGINAL)), Config())
    sha256 = result.pe.sha256
    cache.put(sha256, result)
    entries = list((tmp_path / "cache").rglob("*.json"))
    assert entries
    import json

    payload = json.loads(entries[0].read_text(encoding="utf-8"))
    assert payload["verdict"]["verdict"] == result.verdict.verdict
    assert payload["pe"]["is_pe"] is True
