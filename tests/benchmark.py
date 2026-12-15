"""Comparative benchmark for the optimisation work.

Usage::

    python tests/benchmark.py --path C:\\test\\exefiles\\Code.exe
    python tests/benchmark.py --path C:\\test\\exefiles\\Code.exe --legacy
    python tests/benchmark.py --path C:\\test\\exefiles --both --json-out bench.json

``--legacy`` reconstructs the pre-optimisation hot path at runtime:

* the whole file is read into ``bytes`` and every section is copied;
* pefile performs a full load (exception/relocation directories included);
* entropy is computed over the complete buffer, without sampling;
* the island scan evaluates every 256-byte window with the old per-window
  ``Counter`` + ``math.log2`` loop;
* the CFG builder decodes a fixed 128-instruction window per block and the
  candidate validators use detailed Capstone decoding.

The detection rules, thresholds and weights are identical in both modes, so
the comparison measures performance only.  ``--legacy`` is a benchmark tool,
not a supported runtime mode.
"""

from __future__ import annotations

import argparse
import ctypes
import json
import sys
import time
from ctypes import wintypes
from pathlib import Path
from typing import Any, Optional

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

import analyzer.disassembler as disassembler_module  # noqa: E402
import analyzer.entropy_analyzer as entropy_module  # noqa: E402
import analyzer.pe_parser as pe_parser  # noqa: E402
from analyzer.config import Config  # noqa: E402
from analyzer.disassembler import (  # noqa: E402
    CONDITIONAL_JUMPS,
    Disassembler,
    InstructionInfo,
)
from analyzer.entropy_analyzer import (  # noqa: E402
    EntropyIsland,
    compression_ratio,
    shannon_entropy,
)
from main import analyze_path  # noqa: E402


# ---------------------------------------------------------------------------
# Peak working set (Windows).  For jobs > 1 this reports the parent process
# only; use jobs=1 for a comparable single-process measurement.
# ---------------------------------------------------------------------------
class PROCESS_MEMORY_COUNTERS(ctypes.Structure):
    _fields_ = [
        ("cb", wintypes.DWORD),
        ("PageFaultCount", wintypes.DWORD),
        ("PeakWorkingSetSize", ctypes.c_size_t),
        ("WorkingSetSize", ctypes.c_size_t),
        ("QuotaPeakPagedPoolUsage", ctypes.c_size_t),
        ("QuotaPagedPoolUsage", ctypes.c_size_t),
        ("QuotaPeakNonPagedPoolUsage", ctypes.c_size_t),
        ("QuotaNonPagedPoolUsage", ctypes.c_size_t),
        ("PagefileUsage", ctypes.c_size_t),
        ("PeakPagefileUsage", ctypes.c_size_t),
    ]


_psapi = ctypes.WinDLL("psapi.dll")
_kernel32 = ctypes.WinDLL("kernel32", use_last_error=True)
_kernel32.GetCurrentProcess.restype = wintypes.HANDLE
_psapi.GetProcessMemoryInfo.argtypes = [
    wintypes.HANDLE,
    ctypes.POINTER(PROCESS_MEMORY_COUNTERS),
    wintypes.DWORD,
]
_psapi.GetProcessMemoryInfo.restype = wintypes.BOOL


def peak_working_set_mb() -> float:
    counters = PROCESS_MEMORY_COUNTERS()
    counters.cb = ctypes.sizeof(counters)
    ok = _psapi.GetProcessMemoryInfo(
        _kernel32.GetCurrentProcess(), ctypes.byref(counters), counters.cb
    )
    if not ok:
        return 0.0
    return counters.PeakWorkingSetSize / (1024 * 1024)


# ---------------------------------------------------------------------------
# Legacy reconstruction
# ---------------------------------------------------------------------------
def _legacy_find_islands_in(
    data,
    base_offset: int,
    *,
    window: int,
    threshold: float,
    min_size: int,
    max_gap_windows: int,
):
    if len(data) < window:
        return []
    windows = []
    for offset in range(0, len(data) - window + 1, window):
        chunk = data[offset : offset + window]
        windows.append((offset, window, shannon_entropy(chunk)))
    islands = []
    current_start = None
    current_end = 0
    gap = 0

    def flush():
        nonlocal current_start, current_end, gap
        if current_start is None:
            return
        size = current_end - current_start
        if size >= min_size:
            chunk = data[current_start:current_end]
            islands.append(
                EntropyIsland(
                    offset=base_offset + current_start,
                    size=size,
                    entropy=shannon_entropy(chunk),
                    compression_ratio=compression_ratio(chunk),
                )
            )
        current_start = None
        current_end = 0
        gap = 0

    for offset, size, entropy in windows:
        if entropy <= threshold:
            if current_start is None:
                current_start = offset
                current_end = offset + size
            else:
                if offset > current_end:
                    gap += 1
                    if gap > max_gap_windows:
                        flush()
                        current_start = offset
                current_end = offset + size
                gap = 0
        else:
            if current_start is not None:
                gap += 1
                if gap > max_gap_windows:
                    flush()
    flush()
    return islands


def _legacy_disasm_block(
    self: Disassembler,
    data: bytes,
    rva: int,
    *,
    max_instructions: int = 128,
    max_bytes: Optional[int] = None,
):
    return self.disasm(
        data, rva, count=max_instructions, max_bytes=max_bytes
    )


def _legacy_is_valid_code_at(
    self: Disassembler,
    section,
    rva: int,
    *,
    min_instructions: int = 6,
) -> bool:
    if not self.available:
        return False
    if self.is_inside_string(section, rva):
        return False
    data, start = self.section_bytes(section, rva, limit=256)
    if not data:
        return False
    instructions = self.disasm(data, start, count=min_instructions + 2)
    if len(instructions) < min_instructions:
        return False
    good = 0
    for ins in instructions:
        if ins.mnemonic in ("invalid", "(bad)", "db"):
            break
        if ins.size <= 0:
            break
        if ins.is_padding:
            break
        good += 1
        if ins.is_return or ins.is_unconditional_jump:
            break
    if good < min_instructions:
        return False
    structural = sum(
        1
        for ins in instructions[:good]
        if ins.is_call
        or ins.is_jump
        or ins.is_return
        or ins.mnemonic.startswith(
            ("push", "pop", "sub", "mov", "lea", "test", "cmp")
        )
    )
    return structural >= max(3, good // 2)


def _legacy_is_function_like_at(
    self: Disassembler,
    section,
    rva: int,
    *,
    min_instructions: int = 5,
) -> bool:
    if not self.available:
        return False
    if self.is_inside_string(section, rva):
        return False
    data, start = self.section_bytes(section, rva, limit=256)
    if not data:
        return False
    instructions = self.disasm(data, start, count=10)
    if len(instructions) < 3:
        return False
    if any(
        ins.mnemonic in ("invalid", "(bad)", "db") or ins.size <= 0
        for ins in instructions
    ):
        return False
    first = instructions[0]
    if first.mnemonic.startswith("call") and any(
        ins.is_return for ins in instructions[1:4]
    ):
        return False
    score = 0
    if first.mnemonic.startswith(
        ("push", "sub", "mov", "lea", "xor", "call", "jmp")
    ):
        score += 1
    if first.mnemonic.startswith("push") or first.mnemonic.startswith("sub"):
        score += 1
    if first.mnemonic.startswith("call"):
        score += 1
    for ins in instructions[:5]:
        if ins.mnemonic == "push" and "rbp" in ins.op_str:
            score += 1
        if ins.mnemonic == "mov" and ins.op_str.replace(" ", "") in (
            "rbp,rsp",
            "ebp,esp",
        ):
            score += 2
        if ins.mnemonic == "sub" and "rsp" in ins.op_str:
            score += 2
        if ins.mnemonic == "mov" and "rsp" in ins.op_str and ins.mem_refs:
            score += 1
        if ins.mnemonic == "endbr64":
            score += 1
    for index, ins in enumerate(instructions[:4]):
        if ins.is_return:
            if index <= 2 and any(
                item.mnemonic == "xor" for item in instructions[: index + 1]
            ):
                score += 2
            break
    return score >= 2


def apply_legacy_mode() -> None:
    # Full-file bytes + copied section data.
    original_read_sections = pe_parser._read_sections

    def legacy_read_sections(data, table_offset, count, warnings):
        sections = original_read_sections(data, table_offset, count, warnings)
        for section in sections:
            section.data = bytes(section.data)
        return sections

    pe_parser._read_sections = legacy_read_sections

    def no_mmap(*_args, **_kwargs):
        raise OSError("legacy mode disables mmap")

    pe_parser.mmap.mmap = no_mmap

    # Full pefile load.
    original_pe = pe_parser.pefile.PE

    def legacy_pe(*args, **kwargs):
        kwargs["fast_load"] = False
        return original_pe(*args, **kwargs)

    # Do not replace ``pefile.PE`` in the pefile module itself: pefile's
    # internals resolve the global name ``PE`` and would receive our function.
    # A small proxy keeps the real module for everything except ``PE``.
    class _PeFileProxy:
        PE = staticmethod(legacy_pe)

        def __getattr__(self, name):
            return getattr(original_module, name)

    original_module = pe_parser.pefile
    pe_parser.pefile = _PeFileProxy()
    # A full load has already parsed every directory; the new code explicitly
    # asks for imports/exports/TLS afterwards, which must be a no-op here.
    original_pe.parse_data_directories = lambda *_args, **_kwargs: None

    # Full entropy and the old island scanner.
    entropy_module._ENTROPY_SAMPLE_BYTES = 1 << 40
    entropy_module._COMPRESSION_SAMPLE_BYTES = 1 << 40
    entropy_module._find_islands_in = _legacy_find_islands_in

    # Old CFG/validation strategy.
    Disassembler.disasm_block = _legacy_disasm_block
    Disassembler.is_valid_code_at = _legacy_is_valid_code_at
    Disassembler.is_function_like_at = _legacy_is_function_like_at


# ---------------------------------------------------------------------------
# Benchmark
# ---------------------------------------------------------------------------
def _module_durations(result) -> dict[str, float]:
    return {
        name: round(status.duration_ms, 1)
        for name, status in result.context.module_status.items()
    }


def run_benchmark(path: str, *, legacy: bool, jobs: int = 1) -> dict[str, Any]:
    if legacy:
        apply_legacy_mode()

    config = Config()
    config.jobs = max(1, jobs)
    config.use_cache = False
    config.progress = False

    started = time.perf_counter()
    results = analyze_path(path, config)
    elapsed = time.perf_counter() - started
    files = len(results)
    return {
        "mode": "legacy" if legacy else "new",
        "path": path,
        "jobs": jobs,
        "files": files,
        "elapsed_s": round(elapsed, 3),
        "files_per_sec": round(files / elapsed, 2) if elapsed > 0 else 0.0,
        "peak_working_set_mb": round(peak_working_set_mb(), 1),
        "per_file": [
            {
                "file": result.pe.path,
                "size_mb": round(result.pe.size / (1024 * 1024), 2),
                "verdict": result.verdict.verdict,
                "score": round(result.verdict.score, 4),
                "modules_ms": _module_durations(result),
            }
            for result in results
        ],
    }


def _print_summary(payload: dict[str, Any]) -> None:
    print(
        f"{payload['mode']:6s}  files={payload['files']:4d}  "
        f"elapsed={payload['elapsed_s']:8.3f}s  "
        f"speed={payload['files_per_sec']:7.2f} files/s  "
        f"peak={payload['peak_working_set_mb']:7.1f} MB"
    )
    for item in payload["per_file"][:10]:
        modules = item["modules_ms"]
        print(
            f"  {Path(item['file']).name:34s} {item['size_mb']:7.1f} MB  "
            f"{item['verdict']:8s} {item['score']:5.2f}  "
            f"sections={modules.get('sections', 0):7.1f} ms  "
            f"control_flow={modules.get('control_flow', 0):7.1f} ms  "
            f"signatures={modules.get('signatures', 0):7.1f} ms"
        )


def main(argv: Optional[list[str]] = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--path", required=True, help="file or folder to scan")
    parser.add_argument(
        "--legacy",
        action="store_true",
        help="reconstruct the pre-optimisation hot path",
    )
    parser.add_argument(
        "--both",
        action="store_true",
        help="run the new path and the legacy path in separate processes",
    )
    parser.add_argument("--jobs", type=int, default=1)
    parser.add_argument("--json-out", default="")
    args = parser.parse_args(argv)

    if args.both:
        # Separate processes avoid monkeypatch leakage between modes.
        import subprocess

        reports = []
        for mode in ("new", "legacy"):
            command = [
                sys.executable,
                str(Path(__file__).resolve()),
                "--path",
                args.path,
                "--jobs",
                str(args.jobs),
                "--json-out",
                f"{args.json_out or 'benchmark'}.{mode}.json",
            ]
            if mode == "legacy":
                command.append("--legacy")
            subprocess.run(command, check=False)
        return 0

    payload = run_benchmark(args.path, legacy=args.legacy, jobs=args.jobs)
    _print_summary(payload)
    if args.json_out:
        Path(args.json_out).write_text(
            json.dumps(payload, indent=2, ensure_ascii=False), encoding="utf-8"
        )
        print(f"JSON written to {args.json_out}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
