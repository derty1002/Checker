"""Console and JSON reporting."""

from __future__ import annotations

import json
import sys
import time
from datetime import datetime, timezone
from pathlib import Path
from typing import Iterable, Optional

from analyzer.models import AnalysisResult

try:  # pragma: no cover - optional dependency
    from rich.console import Console
    from rich.table import Table

    RICH_AVAILABLE = True
except Exception:  # pragma: no cover
    Console = None  # type: ignore
    Table = None  # type: ignore
    RICH_AVAILABLE = False


TOOL_NAME = "HolyCheck Detector"
TOOL_VERSION = "0.5.0"

_VERDICT_STYLE = {
    "MATCH": "bold red",
    "SUSPICIOUS": "bold yellow",
    "UNKNOWN": "bold cyan",
    "CLEAN": "bold green",
}


def _fmt_hex(value: Optional[int]) -> str:
    return f"0x{value:X}" if value is not None else "-"


def _result_header(result: AnalysisResult) -> list[str]:
    pe = result.pe
    ep_section = pe.entry_point_section
    lines = [
        f"File:    {pe.path}",
        f"Size:    {pe.size:,} bytes",
        f"SHA256:  {pe.sha256}",
        f"MD5:     {pe.md5}",
        f"Arch:    {pe.arch} ({'x64' if pe.is_64 else 'x86'})   "
        f"Sections: {pe.number_of_sections}   "
        f"EP: {_fmt_hex(pe.entry_point)}"
        + (f" ({ep_section.name})" if ep_section else ""),
    ]
    return lines


def _family_lines(result: AnalysisResult) -> list[str]:
    lines = []
    for family, value in result.verdict.score_breakdown.items():
        if value <= 0:
            continue
        lines.append(f"  {family:<16} {value:>5.2f}")
    return lines


def _finding_lines(result: AnalysisResult, limit: int = 0) -> list[str]:
    lines = []
    findings = result.findings
    if limit:
        findings = findings[:limit]
    for finding in findings:
        location = []
        if finding.rva is not None:
            location.append(f"RVA {_fmt_hex(finding.rva)}")
        if finding.file_offset is not None:
            location.append(f"offset {_fmt_hex(finding.file_offset)}")
        if finding.section:
            location.append(f"section {finding.section}")
        loc = ("  [" + ", ".join(location) + "]") if location else ""
        lines.append(
            f"  [{finding.severity:<6}] {finding.id:<26} {finding.title}{loc}"
        )
        if finding.evidence:
            lines.append(f"             {finding.evidence}")
    return lines


def _hotkey_items(result: AnalysisResult):
    items = getattr(result, "hotkeys", None)
    if items:
        return list(items)
    hotkey_analysis = getattr(result.context, "hotkey_analysis", None)
    return list(getattr(hotkey_analysis, "hotkeys", []) or [])


def _hotkey_lines(result: AnalysisResult, *, verbose: bool = False) -> list[str]:
    hotkeys = _hotkey_items(result)
    if not hotkeys:
        return []
    lines = ["Detected hotkeys:"]
    for hotkey in hotkeys:
        lines.append(f"  [{hotkey.confidence}] {hotkey.combination}")
        lines.append(f"         API: {hotkey.api} ({hotkey.api_source})")
        if hotkey.modifiers is None:
            lines.append("         Modifiers: unknown")
        else:
            flags = ", ".join(
                item
                for item in ("Ctrl", "Shift", "Alt", "Win")
                if hotkey.modifiers
                & {"Ctrl": 0x0002, "Shift": 0x0004, "Alt": 0x0001, "Win": 0x0008}[item]
            )
            suffix = f" ({flags})" if flags else ""
            lines.append(f"         Modifiers: 0x{hotkey.modifiers:X}{suffix}")
        if hotkey.virtual_key is None:
            lines.append("         Virtual Key: unknown")
        else:
            from analyzer.hotkey_recovery import decode_vk

            lines.append(
                f"         Virtual Key: 0x{hotkey.virtual_key:X} "
                f"({decode_vk(hotkey.virtual_key)})"
            )
        lines.append(f"         RVA: {_fmt_hex(hotkey.call_rva)}")
        completeness = "complete" if hotkey.arguments_complete else "partial"
        lines.append(
            f"         Arguments: {hotkey.arguments_recovered}/"
            f"{hotkey.arguments_total} recovered ({completeness})"
        )
        if hotkey.wm_hotkey_linked:
            lines.append(
                f"         WM_HOTKEY: linked at RVA {_fmt_hex(hotkey.wm_hotkey_rva)}"
            )
        else:
            lines.append("         WM_HOTKEY: not linked")
        if verbose:
            resolution = hotkey.api_resolution or {}
            method = resolution.get("method", "unknown")
            slot = resolution.get("slot_rva_hex") or "-"
            string_rva = resolution.get("string_rva_hex") or "-"
            lines.append(
                f"         API resolution: method={method}, slot={slot}, "
                f"string={string_rva}"
            )
            lines.append(
                f"         Hotkey ID: {hotkey.hotkey_id if hotkey.hotkey_id is not None else 'unknown'}"
            )
            for name, source in (hotkey.argument_sources or {}).items():
                if not isinstance(source, dict):
                    continue
                location = source.get("source_rva_hex") or "-"
                lines.append(
                    f"           {name}: {source.get('kind', 'unknown')} "
                    f"at {location}"
                )
            for note in hotkey.notes:
                lines.append(f"         Note: {note}")
    lines.append("")
    return lines


def _api_lines(result: AnalysisResult) -> list[str]:
    analysis = getattr(result.context, "api_analysis", None)
    if analysis is None or not getattr(analysis, "available", False):
        return []
    calls = [
        call
        for call in getattr(analysis, "calls", []) or []
        if getattr(call, "api_name", None)
    ]
    dynamic = [
        call
        for call in calls
        if getattr(call, "resolved", False)
        and getattr(call, "method", "")
        in ("getprocaddress", "ldrgetprocedureaddress", "export_walk")
    ]
    lines = ["API origin tracking:"]
    lines.append(
        f"  calls={len(getattr(analysis, 'calls', []) or [])}  "
        f"indirect={getattr(analysis, 'indirect_call_count', 0)}  "
        f"resolved={len(getattr(analysis, 'resolved_names', []) or [])}"
    )
    if dynamic:
        lines.append("  Dynamically resolved:")
        for call in dynamic[:32]:
            lines.append(
                f"    [{getattr(call, 'confidence', 'LOW')}] "
                f"{getattr(call, 'api_name', '?')} at RVA "
                f"{_fmt_hex(getattr(call, 'call_rva', None))}  "
                f"call={getattr(call, 'call_type', '?')}  "
                f"method={getattr(call, 'method', '?')}"
            )
    if calls:
        lines.append("  Tracked API calls:")
        for call in calls[:48]:
            if getattr(call, "resolved", False) and getattr(call, "api_name", None) in {
                item.api_name for item in dynamic
            }:
                continue
            args = getattr(call, "arguments", {}) or {}
            arg_text = (
                "args=" + ",".join(sorted(args))
                if args
                else "args=not recovered"
            )
            lines.append(
                f"    [{getattr(call, 'confidence', 'LOW')}] "
                f"{getattr(call, 'api_name', '?')} at RVA "
                f"{_fmt_hex(getattr(call, 'call_rva', None))}  "
                f"call={getattr(call, 'call_type', '?')}  "
                f"method={getattr(call, 'method', '?')}  {arg_text}"
            )
        if len(calls) > 48:
            lines.append(f"    ... {len(calls) - 48} more (see JSON report)")
    lines.append("")
    return lines


def _module_lines(result: AnalysisResult) -> list[str]:
    lines = []
    for name, status in result.context.module_status.items():
        message = f" - {status.message}" if status.message else ""
        lines.append(
            f"  {name:<14} {status.status:<11} {status.duration_ms:7.1f} ms{message}"
        )
    return lines


def format_result_text(
    result: AnalysisResult,
    *,
    verbose: bool = False,
    show_findings: bool = True,
) -> str:
    verdict = result.verdict
    lines: list[str] = []
    lines.extend(_result_header(result))
    lines.append("")
    lines.append(f"VERDICT: {verdict.verdict}   (score {verdict.score:.2f})")
    lines.append(f"  {verdict.explanation}")
    if verdict.reasons:
        lines.append("Reasons:")
        for reason in verdict.reasons:
            lines.append(f"  - {reason}")
    lines.append("")
    hotkey_lines = _hotkey_lines(result, verbose=verbose)
    if hotkey_lines:
        lines.extend(hotkey_lines)
    elif verbose:
        lines.append("Detected hotkeys: none")
        lines.append("")
    if verbose:
        lines.extend(_api_lines(result))
    family_lines = _family_lines(result)
    if family_lines:
        lines.append("Evidence families:")
        lines.extend(family_lines)
        lines.append("")
    if show_findings:
        finding_lines = _finding_lines(result, limit=0 if verbose else 40)
        if finding_lines:
            lines.append("Findings:")
            lines.extend(finding_lines)
            if not verbose and len(result.findings) > 40:
                lines.append(
                    f"  ... {len(result.findings) - 40} more (use --verbose)"
                )
            lines.append("")
    if verbose:
        lines.append("Modules:")
        lines.extend(_module_lines(result))
        lines.append("")
    if result.context.errors:
        lines.append("Errors:")
        for error in result.context.errors:
            lines.append(f"  - {error}")
        lines.append("")
    if result.context.warnings:
        lines.append("Warnings:")
        for warning in result.context.warnings:
            lines.append(f"  - {warning}")
        lines.append("")
    if verdict.verdict == "CLEAN":
        lines.append(
            "Note: CLEAN only means the analysed indicators are absent; it is not "
            "proof that the file is safe."
        )
    return "\n".join(lines)


def print_result(
    result: AnalysisResult,
    *,
    verbose: bool = False,
    show_findings: bool = True,
    console=None,
) -> None:
    text = format_result_text(
        result, verbose=verbose, show_findings=show_findings
    )
    if console is not None:
        console.print(text)
        return
    if RICH_AVAILABLE:
        Console().print(text)
    else:
        print(text)


def format_batch_summary(
    results: Iterable[AnalysisResult], *, show_hotkeys: bool = True
) -> str:
    rows = list(results)
    lines = [f"{'VERDICT':<11} {'SCORE':>6}  {'FILE'}"]
    for result in rows:
        lines.append(
            f"{result.verdict.verdict:<11} {result.verdict.score:>6.2f}  {result.pe.path}"
        )
        if show_hotkeys:
            for hotkey in _hotkey_items(result):
                lines.append(
                    f"    [{hotkey.confidence}] {hotkey.combination} "
                    f"(RVA {_fmt_hex(hotkey.call_rva)})"
                )
    counts: dict[str, int] = {}
    for result in rows:
        counts[result.verdict.verdict] = counts.get(result.verdict.verdict, 0) + 1
    summary = "  ".join(f"{name}={count}" for name, count in sorted(counts.items()))
    lines.append("")
    lines.append(f"Total: {len(rows)}   {summary}")
    return "\n".join(lines)


def print_batch_summary(
    results: Iterable[AnalysisResult],
    console=None,
    *,
    show_hotkeys: bool = True,
) -> None:
    text = format_batch_summary(results, show_hotkeys=show_hotkeys)
    if console is not None:
        console.print(text)
    elif RICH_AVAILABLE:
        Console().print(text)
    else:
        print(text)


class ProgressReporter:
    """Single-line folder-scan progress on stderr.

    Live updates are only drawn on a TTY, so redirected output and JSON
    reports stay clean.  ``--quiet`` disables the reporter entirely.
    """

    def __init__(self, total: int, path: str, *, enabled: bool = True):
        self.total = max(total, 0)
        self.path = path
        self.enabled = bool(enabled and self.total > 0)
        self.started_at = time.monotonic()
        self.tty = sys.stderr.isatty()
        self.last_len = 0

    def start(self) -> None:
        if not self.enabled:
            return
        print(
            f"{TOOL_NAME}\n\nScanning: {self.path}\n\nFiles found: {self.total}",
            file=sys.stderr,
        )
        if not self.tty:
            print("", file=sys.stderr)

    def update(self, done: int, counts: dict[str, int]) -> None:
        if not self.enabled or not self.tty:
            return
        elapsed = max(time.monotonic() - self.started_at, 1e-9)
        speed = done / elapsed
        percent = (100.0 * done / self.total) if self.total else 0.0
        minutes, seconds = divmod(int(elapsed), 60)
        stats = "  ".join(f"{name}: {value}" for name, value in sorted(counts.items()))
        line = (
            f"Processed: {done} / {self.total}  "
            f"Progress: {percent:5.1f}%  "
            f"Speed: {speed:5.1f} files/sec  "
            f"Elapsed: {minutes:02d}:{seconds:02d}  {stats}"
        )
        padding = max(0, self.last_len - len(line))
        sys.stderr.write("\r" + line + (" " * padding))
        sys.stderr.flush()
        self.last_len = len(line)

    def finish(self, counts: dict[str, int]) -> None:
        if not self.enabled:
            return
        if self.tty:
            self.update(self.total, counts)
            sys.stderr.write("\n")
            sys.stderr.flush()


def results_to_payload(results: Iterable[AnalysisResult]) -> dict:
    return {
        "tool": TOOL_NAME,
        "version": TOOL_VERSION,
        "generated_at": datetime.now(timezone.utc).isoformat(),
        "results": [result.to_dict() for result in results],
    }


def write_json_report(
    results: Iterable[AnalysisResult],
    path: str,
    *,
    indent: int = 2,
) -> Path:
    payload = results_to_payload(results)
    target = Path(path)
    if target.parent and str(target.parent):
        target.parent.mkdir(parents=True, exist_ok=True)
    with target.open("w", encoding="utf-8") as handle:
        json.dump(payload, handle, ensure_ascii=False, indent=indent)
    return target
