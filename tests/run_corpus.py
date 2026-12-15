"""Corpus metrics and degradation tests for HolyCheck Detector.

Run from the project root:

    python tests/run_corpus.py [corpus-dir]

The script expects the corpus described in README.md.  It reports
false-positive, false-negative and unknown rates and verifies that the
detector degrades gracefully when capstone is unavailable or modules are
disabled.
"""

from __future__ import annotations

import json
import os
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from analyzer import disassembler as disassembler_module  # noqa: E402
from analyzer.config import Config  # noqa: E402
from main import analyze_file, analyze_path  # noqa: E402


MALICIOUS = {"modified_holycheck.exe"}
BENIGN = {
    "original_holycheck.exe",
    "normal_notepad.exe",
    "hotkey_everything.exe",
    "rpm_processhacker.exe",
    "createthread_msinfo32.exe",
    "virtualprotect_apple.exe",
    "packed_upx.exe",
    "extrasection_rx.exe",
    "extrasection_rwx.exe",
    "wrapper_benign.exe",
}


def evaluate(corpus: Path) -> dict:
    config = Config()
    # Regression metrics must always run the current rules on the current
    # files, never reuse a previous result.
    config.use_cache = False
    config.jobs = 1
    results = analyze_path(str(corpus), config)
    rows = []
    true_positive = false_negative = false_positive = true_negative = 0
    unknown = suspicious = 0

    for result in results:
        name = os.path.basename(result.pe.path)
        verdict = result.verdict.verdict
        if verdict == "UNKNOWN":
            unknown += 1
        if verdict == "SUSPICIOUS":
            suspicious += 1

        if name in MALICIOUS:
            if verdict == "MATCH":
                true_positive += 1
                expected = "MATCH"
            else:
                false_negative += 1
                expected = "MATCH"
        elif name in BENIGN:
            if verdict == "MATCH":
                false_positive += 1
                expected = "not MATCH"
            else:
                true_negative += 1
                expected = "not MATCH"
        else:
            expected = "(unlabelled)"

        rows.append(
            {
                "file": name,
                "verdict": verdict,
                "score": round(result.verdict.score, 2),
                "expected": expected,
            }
        )

    total = len(results)
    malicious_total = len(MALICIOUS)
    benign_total = len(BENIGN)
    metrics = {
        "total": total,
        "true_positive": true_positive,
        "false_negative": false_negative,
        "false_positive": false_positive,
        "true_negative": true_negative,
        "unknown": unknown,
        "suspicious": suspicious,
        "false_positive_rate": false_positive / benign_total if benign_total else 0.0,
        "false_negative_rate": false_negative / malicious_total if malicious_total else 0.0,
        "unknown_rate": unknown / total if total else 0.0,
        "suspicious_rate": suspicious / total if total else 0.0,
        "rows": rows,
    }
    return metrics


def _print_metrics(metrics: dict) -> None:
    print(f"{'VERDICT':<11} {'SCORE':>6}  {'EXPECTED':<10}  FILE")
    for row in metrics["rows"]:
        print(
            f"{row['verdict']:<11} {row['score']:>6.2f}  "
            f"{row['expected']:<10}  {row['file']}"
        )
    print()
    print(f"Total files:          {metrics['total']}")
    print(f"True positives:       {metrics['true_positive']}")
    print(f"False negatives:      {metrics['false_negative']}")
    print(f"False positives:      {metrics['false_positive']}")
    print(f"True negatives:       {metrics['true_negative']}")
    print(f"Unknown:              {metrics['unknown']}")
    print(f"Suspicious:           {metrics['suspicious']}")
    print(f"False-positive rate:  {metrics['false_positive_rate']:.1%}")
    print(f"False-negative rate:  {metrics['false_negative_rate']:.1%}")
    print(f"Unknown rate:         {metrics['unknown_rate']:.1%}")
    print(f"Suspicious rate:      {metrics['suspicious_rate']:.1%}")


def degradation_tests(corpus: Path) -> list[tuple[str, bool, str]]:
    checks: list[tuple[str, bool, str]] = []
    modified = corpus / "modified_holycheck.exe"
    notepad = corpus / "normal_notepad.exe"

    # 1. capstone unavailable -> no MATCH, benign becomes UNKNOWN.
    original_flag = disassembler_module.CAPSTONE_AVAILABLE
    disassembler_module.CAPSTONE_AVAILABLE = False
    try:
        if notepad.exists():
            result = analyze_file(str(notepad), Config())
            checks.append(
                (
                    "capstone missing: benign -> UNKNOWN",
                    result.verdict.verdict == "UNKNOWN",
                    result.verdict.verdict,
                )
            )
        if modified.exists():
            result = analyze_file(str(modified), Config())
            checks.append(
                (
                    "capstone missing: modified -> not MATCH",
                    result.verdict.verdict != "MATCH",
                    result.verdict.verdict,
                )
            )
    finally:
        disassembler_module.CAPSTONE_AVAILABLE = original_flag

    # 2. disabling the code modules makes a clean result inconclusive.
    if notepad.exists():
        config = Config()
        config.enable_loader = False
        config.enable_hotkey = False
        config.enable_control_flow = False
        result = analyze_file(str(notepad), config)
        checks.append(
            (
                "core modules disabled: benign -> UNKNOWN",
                result.verdict.verdict == "UNKNOWN",
                result.verdict.verdict,
            )
        )

    # 3. disabling signatures must not affect the MATCH.
    if modified.exists():
        config = Config()
        config.enable_signatures = False
        result = analyze_file(str(modified), config)
        checks.append(
            (
                "signatures disabled: modified -> MATCH",
                result.verdict.verdict == "MATCH",
                result.verdict.verdict,
            )
        )

    # 4. disabling structural sections must not affect the MATCH.
    if modified.exists():
        config = Config()
        config.enable_sections = False
        result = analyze_file(str(modified), config)
        checks.append(
            (
                "sections disabled: modified -> MATCH",
                result.verdict.verdict == "MATCH",
                result.verdict.verdict,
            )
        )

    return checks


def main(argv: list[str]) -> int:
    corpus = Path(argv[1]) if len(argv) > 1 else Path("corpus")
    if not corpus.is_dir():
        print(f"corpus directory not found: {corpus}", file=sys.stderr)
        return 2

    metrics = evaluate(corpus)
    _print_metrics(metrics)

    print("\nDegradation checks:")
    checks = degradation_tests(corpus)
    failed = 0
    for name, ok, actual in checks:
        print(f"  [{'PASS' if ok else 'FAIL'}] {name} (got {actual})")
        if not ok:
            failed += 1

    output = {
        "metrics": metrics,
        "degradation": [
            {"name": name, "passed": ok, "actual": actual}
            for name, ok, actual in checks
        ],
    }
    report_path = corpus.parent / "tests" / "metrics_report.json"
    report_path.parent.mkdir(parents=True, exist_ok=True)
    report_path.write_text(json.dumps(output, indent=2), encoding="utf-8")
    print(f"\nMetrics written to {report_path}")

    if metrics["false_positive"] or metrics["false_negative"] or failed:
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv))
