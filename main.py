"""HolyCheck Detector - command line entry point.

Static analysis only: the analysed files are never executed, loaded as
libraries or passed to a subprocess.
"""

from __future__ import annotations

import argparse
import sys
import time
from concurrent.futures import ProcessPoolExecutor, as_completed
from multiprocessing import freeze_support
from pathlib import Path
from typing import Iterable, Optional

from analyzer.api_analyzer import analyze_apis
from analyzer.cache import AnalysisCache, hash_file
from analyzer.config import Config
from analyzer.control_flow_analyzer import analyze_control_flow
from analyzer.disassembler import Disassembler
from analyzer.entrypoint_analyzer import analyze_entrypoint
from analyzer.hotkey_analyzer import analyze_hotkey
from analyzer.import_analyzer import analyze_imports
from analyzer.loader_analyzer import analyze_loader
from analyzer.models import AnalysisContext, AnalysisResult, Finding, PEInfo
from analyzer.pe_parser import parse_pe
from analyzer.section_analyzer import analyze_sections
from analyzer.signature_analyzer import analyze_signatures
from detection.rules import collect_evidence
from detection.scoring import compute_score
from detection.verdict import MATCH, decide
from reports.report import (
    TOOL_NAME,
    TOOL_VERSION,
    ProgressReporter,
    print_batch_summary,
    print_result,
    write_json_report,
)

_SEVERITY_ORDER = {
    "MATCH": 0,
    "STRONG": 1,
    "WEAK": 2,
    "INFO": 3,
}

# Modules whose absence makes a "no evidence" result inconclusive.
_CORE_MODULES = (
    "sections",
    "entrypoint",
    "imports",
    "control_flow",
    "loader",
    "hotkey",
)


class ModuleRunner:
    def __init__(self, context: AnalysisContext):
        self.context = context

    def run(self, name: str, enabled: bool, func):
        if not enabled:
            self.context.set_status(name, "skipped", "disabled by configuration")
            return None
        started = time.perf_counter()
        try:
            result = func()
        except Exception as exc:  # keep the scan going
            duration = (time.perf_counter() - started) * 1000.0
            self.context.set_status(name, "error", str(exc), duration)
            self.context.errors.append(f"{name}: {exc}")
            self.context.analysis_incomplete = True
            return None
        duration = (time.perf_counter() - started) * 1000.0
        if result is not None and getattr(result, "available", True) is False:
            self.context.set_status(
                name, "partial", "module ran but analysis was unavailable", duration
            )
            self.context.analysis_incomplete = True
        else:
            self.context.set_status(name, "ok", "", duration)
        return result


def _collect_findings(context: AnalysisContext) -> list[Finding]:
    findings: list[Finding] = []
    for module in (
        context.section_analysis,
        context.entrypoint_analysis,
        context.import_analysis,
        context.cfg_analysis,
        context.api_analysis,
        context.loader_analysis,
        context.hotkey_analysis,
        context.signature_analysis,
    ):
        if module is None:
            continue
        findings.extend(getattr(module, "findings", []))
    findings.sort(
        key=lambda finding: (
            _SEVERITY_ORDER.get(finding.severity, 9),
            finding.module,
            finding.id,
        )
    )
    return findings


def _release_file_data(pe, context: AnalysisContext) -> None:
    """Drop section views and the file mapping after a file is analysed."""
    for section in pe.sections:
        section.data = b""
    pe.header_bytes = b""
    if context.cfg_analysis is not None:
        # The decoded CFG is only needed while the detection modules run.
        context.cfg_analysis.cfg = None
    pe.close_buffer()


def analyze_file(
    path: str,
    config: Config,
    *,
    known_sha256: Optional[str] = None,
    known_md5: Optional[str] = None,
) -> AnalysisResult:
    pe = parse_pe(
        path, known_sha256=known_sha256, known_md5=known_md5
    )
    context = AnalysisContext(pe=pe, config=config)
    try:
        return _analyze_loaded(pe, context, config)
    finally:
        _release_file_data(pe, context)


def _analyze_loaded(
    pe, context: AnalysisContext, config: Config
) -> AnalysisResult:
    runner = ModuleRunner(context)

    if not pe.is_pe:
        context.analysis_incomplete = True
        context.errors.append("file is not a recognised PE image")
        evidence = collect_evidence(context)
        score = compute_score(evidence)
        verdict = decide(context, score, config)
        return AnalysisResult(
            pe=pe, context=context, verdict=verdict, findings=[]
        )

    disassembler = Disassembler(pe)
    if not disassembler.available:
        context.analysis_incomplete = True
        for message in disassembler.errors:
            context.warnings.append(message)

    # ---- structural / code modules -----------------------------------
    context.section_analysis = runner.run(
        "sections",
        config.enable_sections,
        lambda: analyze_sections(
            pe,
            disassembler=disassembler if disassembler.available else None,
            detect_islands=config.enable_sections,
        ),
    )
    if (
        context.section_analysis is not None
        and context.section_analysis.island_scan_sampled
    ):
        # A capped island scan must never silently produce CLEAN.
        context.analysis_incomplete = True
        context.warnings.append(
            "hidden-island scan was limited to the head and tail of a very "
            "large high-entropy section"
        )

    context.entrypoint_analysis = runner.run(
        "entrypoint",
        config.enable_entrypoint,
        lambda: analyze_entrypoint(
            pe, disassembler=disassembler if disassembler.available else None
        ),
    )
    context.cfg_analysis = runner.run(
        "control_flow",
        config.enable_control_flow,
        lambda: analyze_control_flow(
            pe,
            disassembler,
            code_window=config.code_window,
            max_instructions=config.max_cfg_instructions,
            max_blocks=config.max_cfg_blocks,
            max_block_bytes=config.max_block_bytes,
        ),
    )
    context.api_analysis = runner.run(
        "api_tracking",
        config.enable_api_tracking,
        lambda: analyze_apis(
            pe,
            disassembler,
            context.cfg_analysis,
            code_window=config.code_window,
        ),
    )
    context.import_analysis = runner.run(
        "imports",
        config.enable_imports,
        lambda: analyze_imports(pe, api_analysis=context.api_analysis),
    )
    context.loader_analysis = runner.run(
        "loader",
        config.enable_loader,
        lambda: analyze_loader(
            pe,
            disassembler,
            context.cfg_analysis,
            context.section_analysis,
            api_analysis=context.api_analysis,
            code_window=config.code_window,
        ),
    )
    context.hotkey_analysis = runner.run(
        "hotkey",
        config.enable_hotkey,
        lambda: analyze_hotkey(
            pe,
            disassembler,
            context.cfg_analysis,
            context.loader_analysis,
            context.section_analysis,
            context.import_analysis,
            context.api_analysis,
        ),
    )
    context.signature_analysis = runner.run(
        "signatures",
        config.enable_signatures,
        lambda: analyze_signatures(
            pe,
            signatures_file=config.signatures_file,
            yara_rules_file=config.yara_rules_file,
        ),
    )

    # ---- incomplete-analysis bookkeeping -----------------------------
    if not disassembler.available:
        context.analysis_incomplete = True
    for name in _CORE_MODULES:
        status = context.module_status.get(name)
        if status is not None and status.status in ("skipped", "error", "partial"):
            context.analysis_incomplete = True
    if pe.parse_errors:
        context.analysis_incomplete = True

    # ---- detection ----------------------------------------------------
    evidence = collect_evidence(context)
    score = compute_score(evidence)
    verdict = decide(context, score, config)

    hotkeys = (
        list(context.hotkey_analysis.hotkeys)
        if context.hotkey_analysis is not None
        else []
    )
    return AnalysisResult(
        pe=pe,
        context=context,
        verdict=verdict,
        findings=_collect_findings(context),
        hotkeys=hotkeys,
    )


def iter_targets(path: Path, config: Config) -> Iterable[Path]:
    if path.is_file():
        yield path
        return
    if not path.is_dir():
        return
    pattern = "**/*" if config.recursive else "*"
    extensions = tuple(ext.lower() for ext in config.extensions)
    for candidate in sorted(path.glob(pattern)):
        if not candidate.is_file():
            continue
        if candidate.suffix.lower() in extensions:
            yield candidate


def _error_result(path: str, config: Config, exc: BaseException) -> AnalysisResult:
    """Build an UNKNOWN result for a file that could not be analysed."""
    message = f"analysis failed: {exc}"
    pe = PEInfo(
        path=path,
        size=0,
        sha256="",
        md5="",
        is_pe=False,
        parse_errors=[message],
    )
    context = AnalysisContext(pe=pe, config=config)
    context.errors.append(message)
    context.analysis_incomplete = True
    evidence = collect_evidence(context)
    score = compute_score(evidence)
    verdict = decide(context, score, config)
    return AnalysisResult(pe=pe, context=context, verdict=verdict, findings=[])


def _analyze_worker(payload) -> AnalysisResult:
    path, config, sha256, md5 = payload
    try:
        return analyze_file(
            path, config, known_sha256=sha256, known_md5=md5
        )
    except BaseException as exc:  # a worker failure must not stop the scan
        return _error_result(path, config, exc)


def _add_verdict(counts: dict[str, int], result: AnalysisResult) -> None:
    name = result.verdict.verdict
    counts[name] = counts.get(name, 0) + 1


def analyze_path(
    path: str,
    config: Config,
    progress: Optional[ProgressReporter] = None,
    *,
    show_progress: bool = False,
) -> list[AnalysisResult]:
    root = Path(path)
    try:
        targets = list(iter_targets(root, config))
    except Exception as exc:
        print(f"error while listing {root}: {exc}", file=sys.stderr)
        return []

    if progress is None and show_progress:
        progress = ProgressReporter(len(targets), str(root))
    if progress is not None:
        progress.start()
    if not targets:
        return []

    cache = AnalysisCache(config.cache_dir) if config.use_cache else None
    if cache is not None:
        cache.prepare(config)

    results: list[AnalysisResult] = []
    counts: dict[str, int] = {}
    pending: list[tuple[str, Optional[str], Optional[str]]] = []

    # Cache lookups happen in the parent, before any worker is started.
    for target in targets:
        target_str = str(target)
        sha256: Optional[str] = None
        md5: Optional[str] = None
        if cache is not None:
            try:
                sha256, md5, _ = hash_file(target_str)
            except Exception as exc:
                result = _error_result(target_str, config, exc)
                results.append(result)
                _add_verdict(counts, result)
                if progress is not None:
                    progress.update(len(results), counts)
                continue
            cached = cache.get(sha256)
            if cached is not None:
                cached.pe.path = target_str
                results.append(cached)
                _add_verdict(counts, cached)
                if progress is not None:
                    progress.update(len(results), counts)
                continue
        pending.append((target_str, sha256, md5))

    workers = min(max(1, int(config.jobs)), len(pending))
    if workers > 1:
        with ProcessPoolExecutor(max_workers=workers) as pool:
            futures = {
                pool.submit(_analyze_worker, (item[0], config, item[1], item[2])): item
                for item in pending
            }
            for future in as_completed(futures):
                target_str, sha256, _ = futures[future]
                try:
                    result = future.result()
                except BaseException as exc:
                    result = _error_result(target_str, config, exc)
                if cache is not None and sha256:
                    cache.put(sha256, result)
                results.append(result)
                _add_verdict(counts, result)
                if progress is not None:
                    progress.update(len(results), counts)
    else:
        for target_str, sha256, md5 in pending:
            result = _analyze_worker((target_str, config, sha256, md5))
            if cache is not None and sha256:
                cache.put(sha256, result)
            results.append(result)
            _add_verdict(counts, result)
            if progress is not None:
                progress.update(len(results), counts)

    results.sort(key=lambda item: item.verdict.score, reverse=True)
    if progress is not None:
        progress.finish(counts)
    return results


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="holycheck-detector",
        description=(
            "Static detector for the HolyCheck hotkey-injection modifier. "
            "Files are parsed and disassembled only; they are never executed."
        ),
    )
    parser.add_argument("path", help="PE file or directory to analyse")
    parser.add_argument(
        "--json",
        dest="json_path",
        default="",
        help="write a JSON report to this path",
    )
    parser.add_argument(
        "--verbose", "-v", action="store_true", help="show modules and all findings"
    )
    parser.add_argument(
        "--quiet", "-q", action="store_true", help="only print verdict summaries"
    )
    parser.add_argument(
        "--show-hotkeys",
        action=argparse.BooleanOptionalAction,
        default=True,
        help=(
            "show recovered hotkey combinations in batch summaries "
            "(default: enabled; use --no-show-hotkeys to hide)"
        ),
    )
    parser.add_argument(
        "--recursive",
        action=argparse.BooleanOptionalAction,
        default=True,
        help="recurse into subdirectories (default: true)",
    )
    parser.add_argument(
        "--threshold-suspicious",
        type=float,
        default=Config.threshold_suspicious,
        help="aggregate score needed for SUSPICIOUS",
    )
    parser.add_argument(
        "--threshold-match",
        type=float,
        default=Config.threshold_match,
        help="aggregate score shown with a MATCH verdict",
    )
    parser.add_argument(
        "--code-window",
        type=lambda value: int(value, 0),
        default=Config.code_window,
        help="bytes after the entry point to follow (default: 0x4000)",
    )
    parser.add_argument(
        "--signatures-file",
        default="",
        help="custom signature JSON (default: signatures/builtin.json)",
    )
    parser.add_argument(
        "--yara-rules",
        default="",
        help="optional YARA rules file (requires yara-python)",
    )
    for name in (
        "sections",
        "entrypoint",
        "imports",
        "loader",
        "hotkey",
        "control-flow",
        "api-tracking",
        "signatures",
    ):
        attribute = "enable_" + name.replace("-", "_")
        parser.add_argument(
            f"--{name}",
            dest=attribute,
            action=argparse.BooleanOptionalAction,
            default=True,
            help=f"enable/disable the {name} module (default: enabled)",
        )
    parser.add_argument(
        "--jobs",
        type=int,
        default=Config.jobs,
        help=(
            "number of worker processes for folder scans "
            f"(default: {Config.jobs}, use 1 for sequential)"
        ),
    )
    parser.add_argument(
        "--cache",
        dest="use_cache",
        action=argparse.BooleanOptionalAction,
        default=True,
        help="reuse results by SHA-256 and rule version (default: enabled)",
    )
    parser.add_argument(
        "--cache-dir",
        default="",
        help="cache directory (default: %%LOCALAPPDATA%%\\HolyCheckDetector\\cache)",
    )
    parser.add_argument(
        "--progress",
        dest="progress",
        action=argparse.BooleanOptionalAction,
        default=True,
        help="show folder-scan progress on stderr (default: enabled)",
    )
    parser.add_argument(
        "--version",
        action="version",
        version=f"{TOOL_NAME} {TOOL_VERSION}",
    )
    return parser


def config_from_args(args: argparse.Namespace) -> Config:
    config = Config()
    config.recursive = args.recursive
    config.verbose = args.verbose
    config.show_hotkeys = args.show_hotkeys
    config.threshold_suspicious = args.threshold_suspicious
    config.threshold_match = args.threshold_match
    config.code_window = args.code_window
    config.signatures_file = args.signatures_file
    config.yara_rules_file = args.yara_rules
    config.enable_sections = args.enable_sections
    config.enable_entrypoint = args.enable_entrypoint
    config.enable_imports = args.enable_imports
    config.enable_loader = args.enable_loader
    config.enable_hotkey = args.enable_hotkey
    config.enable_control_flow = args.enable_control_flow
    config.enable_api_tracking = args.enable_api_tracking
    config.enable_signatures = args.enable_signatures
    config.jobs = max(1, args.jobs)
    config.use_cache = args.use_cache
    config.cache_dir = args.cache_dir
    config.progress = args.progress
    return config


def main(argv: Optional[list[str]] = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    config = config_from_args(args)

    root = Path(args.path)
    if not root.exists():
        print(f"error: path does not exist: {root}", file=sys.stderr)
        return 2

    try:
        results = analyze_path(
            str(root),
            config,
            show_progress=(
                root.is_dir() and config.progress and not args.quiet
            ),
        )
    except KeyboardInterrupt:  # pragma: no cover
        print("interrupted", file=sys.stderr)
        return 130
    except Exception as exc:  # pragma: no cover
        print(f"fatal error: {exc}", file=sys.stderr)
        return 2

    if not results:
        print("no matching files found", file=sys.stderr)
        return 2

    single = len(results) == 1 and root.is_file()
    if single:
        if not args.quiet:
            print_result(
                results[0],
                verbose=config.verbose,
                show_findings=config.show_findings,
            )
        else:
            print_batch_summary(
                results, show_hotkeys=config.show_hotkeys
            )
    else:
        if config.verbose and not args.quiet:
            for result in results:
                print_result(
                    result,
                    verbose=True,
                    show_findings=config.show_findings,
                )
                print()
        print_batch_summary(results, show_hotkeys=config.show_hotkeys)

    if args.json_path:
        try:
            target = write_json_report(
                results, args.json_path, indent=config.json_indent
            )
            if not args.quiet:
                print(f"\nJSON report written to {target}")
        except Exception as exc:
            print(f"error writing JSON report: {exc}", file=sys.stderr)
            return 2

    return 1 if any(result.verdict.verdict == MATCH for result in results) else 0


if __name__ == "__main__":  # pragma: no cover
    # Required for ProcessPoolExecutor in a PyInstaller one-file build.
    freeze_support()
    sys.exit(main())
