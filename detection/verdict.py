"""Verdict logic.

The verdict is intentionally conservative:

* ``MATCH`` requires the loader core, the hotkey core *and* the hand-off
  architecture, each reaching its own threshold.  No single module and no
  combination of generic API imports can produce it.
* ``SUSPICIOUS`` means strong but incomplete evidence.
* ``UNKNOWN`` means the analysis could not be completed (missing capstone,
  parse errors) or the file is not a PE.
* ``CLEAN`` means no strong evidence was found.  It is *not* a proof of safety
  and the report says so.
"""

from __future__ import annotations

from typing import Any

from analyzer.models import (
    AnalysisContext,
    VerdictResult,
)

from .scoring import ScoreResult


CLEAN = "CLEAN"
UNKNOWN = "UNKNOWN"
SUSPICIOUS = "SUSPICIOUS"
MATCH = "MATCH"


def _fmt(value: float) -> str:
    return f"{value:.2f}"


def decide(
    context: AnalysisContext,
    score: ScoreResult,
    config: Any,
) -> VerdictResult:
    pe = context.pe
    family = score.family_scores
    reasons: list[str] = []

    loader_min = getattr(config, "loader_core_min", 2.0)
    hotkey_min = getattr(config, "hotkey_core_min", 2.0)
    handoff_min = getattr(config, "handoff_min", 1.0)
    suspicious_threshold = getattr(config, "threshold_suspicious", 3.0)

    # The score is necessary but not sufficient: the characteristic signals
    # themselves must be present.  This keeps a generic PEB walker or a plain
    # hotkey pump from reaching MATCH through weak corroborating evidence.
    loader = context.loader_analysis
    loader_legacy_confirmed = bool(
        loader is not None
        and getattr(loader, "peb_access", False)
        and getattr(loader, "ldr_access", False)
        and (
            getattr(loader, "name_hash_loop", False)
            or getattr(loader, "export_parse", False)
        )
    )
    # An alternative loader architecture does not walk the PEB/export tables:
    # it installs an FF 25 hook on ExitProcess, resolves APIs dynamically and
    # allocates/protects executable memory (or hands control to an injected
    # thread) before restoring the register state and jumping to the original
    # entry point.
    loader_alt_confirmed = bool(
        loader is not None
        and getattr(loader, "ff25_stub_write", False)
        and getattr(loader, "exitprocess_hook", False)
        and getattr(loader, "runtime_loader_resolution", False)
        and (
            getattr(loader, "dynamic_code_memory", False)
            or getattr(loader, "create_thread_handoff", False)
        )
    )
    loader_confirmed = loader_legacy_confirmed or loader_alt_confirmed
    hotkey = context.hotkey_analysis
    hotkey_confirmed = bool(
        hotkey is not None
        and (
            getattr(hotkey, "register_hotkey_call", False)
            or getattr(hotkey, "resolved_hotkey_call", False)
        )
        and getattr(hotkey, "wm_hotkey_compare", False)
        and getattr(hotkey, "message_loop", False)
    )
    cfg = context.cfg_analysis
    handoff_confirmed = bool(
        cfg is not None
        and getattr(cfg, "backward_handoff", False)
        and (
            bool(getattr(cfg, "restore_jumps", []))
            or getattr(cfg, "entry_register_save", False)
        )
    )

    loader_ok = (
        family.get("loader_core", 0.0) >= loader_min and loader_confirmed
    )
    hotkey_ok = (
        family.get("hotkey_core", 0.0) >= hotkey_min and hotkey_confirmed
    )
    handoff_ok = (
        family.get("handoff", 0.0) >= handoff_min and handoff_confirmed
    )

    matched_families = [
        name for name, value in family.items() if value >= 0.5
    ]

    # ---- hard preconditions ------------------------------------------
    if not pe.is_pe:
        return VerdictResult(
            verdict=UNKNOWN,
            score=score.total,
            threshold_match=getattr(config, "threshold_match", 6.0),
            threshold_suspicious=suspicious_threshold,
            explanation=(
                "The file is not a valid PE image, so the modifier architecture cannot "
                "be assessed.  This is not a statement about the file's safety."
            ),
            matched_families=matched_families,
            score_breakdown=score.family_scores,
            reasons=["not a PE file"],
        )

    if pe.parse_errors:
        reasons.append("PE parse errors: " + "; ".join(pe.parse_errors[:3]))

    code_unavailable = (
        context.cfg_analysis is not None
        and not getattr(context.cfg_analysis, "available", False)
    )

    # ---- mandatory MATCH conditions ----------------------------------
    match = loader_ok and hotkey_ok and handoff_ok

    if match:
        if loader_ok:
            reasons.append(
                f"loader core present (score {_fmt(family['loader_core'])} >= "
                f"{_fmt(loader_min)})"
            )
        if hotkey_ok:
            reasons.append(
                f"hotkey core present (score {_fmt(family['hotkey_core'])} >= "
                f"{_fmt(hotkey_min)})"
            )
        if handoff_ok:
            reasons.append(
                f"hand-off architecture present (score {_fmt(family['handoff'])} >= "
                f"{_fmt(handoff_min)})"
            )
        hotkey_name = None
        if context.hotkey_analysis is not None:
            hotkey_name = getattr(context.hotkey_analysis, "hotkey_name", None)
        hotkey_text = f" Hotkey: {hotkey_name}." if hotkey_name else ""
        if loader_legacy_confirmed:
            loader_text = (
                "an appended loader that resolves APIs through the PEB and export "
                "tables"
            )
        else:
            loader_text = (
                "an appended loader that installs an ExitProcess hook, resolves APIs "
                "dynamically and uses executable memory or an injected thread"
            )
        return VerdictResult(
            verdict=MATCH,
            score=score.total,
            threshold_match=getattr(config, "threshold_match", 6.0),
            threshold_suspicious=suspicious_threshold,
            explanation=(
                "The file matches the characteristic modifier architecture: "
                + loader_text
                + ", a system-wide hotkey listener that dispatches on WM_HOTKEY, and a "
                "register-restoring hand-off to the original entry point.  All three "
                "evidence families were found in the same entry-point region."
                + hotkey_text
            ),
            matched_families=matched_families,
            score_breakdown=score.family_scores,
            reasons=reasons,
        )

    # ---- partial strong evidence -------------------------------------
    strong_partial = (loader_ok or hotkey_ok) and score.total >= suspicious_threshold
    high_total = score.total >= suspicious_threshold

    if strong_partial or high_total:
        if loader_ok and not hotkey_ok:
            reasons.append("loader core present but no hotkey core")
        if hotkey_ok and not loader_ok:
            reasons.append("hotkey core present but no loader core")
        if (loader_ok or hotkey_ok) and not handoff_ok:
            reasons.append("no register-restoring hand-off to an earlier section")
        if not reasons:
            reasons.append(
                f"aggregate score {_fmt(score.total)} reached the suspicious threshold "
                f"{_fmt(suspicious_threshold)}"
            )
        return VerdictResult(
            verdict=SUSPICIOUS,
            score=score.total,
            threshold_match=getattr(config, "threshold_match", 6.0),
            threshold_suspicious=suspicious_threshold,
            explanation=(
                "The file shows strong but incomplete evidence of the modifier "
                "architecture.  One or more required families (loader core, hotkey "
                "core, hand-off) is missing or below threshold, so it is not reported "
                "as a match."
            ),
            matched_families=matched_families,
            score_breakdown=score.family_scores,
            reasons=reasons,
        )

    # ---- incomplete analysis -----------------------------------------
    if code_unavailable or context.analysis_incomplete:
        if code_unavailable:
            reasons.append("machine-code analysis was unavailable (capstone missing)")
        if context.analysis_incomplete:
            reasons.append("one or more analysis modules were skipped or failed")
        return VerdictResult(
            verdict=UNKNOWN,
            score=score.total,
            threshold_match=getattr(config, "threshold_match", 6.0),
            threshold_suspicious=suspicious_threshold,
            explanation=(
                "No strong evidence was found, but the analysis was incomplete, so no "
                "reliable conclusion can be drawn.  This is not a statement that the "
                "file is safe."
            ),
            matched_families=matched_families,
            score_breakdown=score.family_scores,
            reasons=reasons,
        )

    # ---- clean --------------------------------------------------------
    reasons.append("no loader core, hotkey core or hand-off architecture detected")
    return VerdictResult(
        verdict=CLEAN,
        score=score.total,
        threshold_match=getattr(config, "threshold_match", 6.0),
        threshold_suspicious=suspicious_threshold,
        explanation=(
            "No evidence of the specific modifier architecture was found.  CLEAN only "
            "means that the analysed indicators are absent; it is not proof that the "
            "file is safe or unmodified."
        ),
        matched_families=matched_families,
        score_breakdown=score.family_scores,
        reasons=reasons,
    )
