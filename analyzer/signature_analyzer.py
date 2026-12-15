"""Signature matching.

Two independent sources are supported:

* a small builtin JSON file of generic byte/string patterns, and
* optional YARA rules when ``yara-python`` is installed and a rules file is
  supplied.

Signatures only corroborate capstone findings.  A signature match never raises
the verdict to MATCH on its own.
"""

from __future__ import annotations

import json
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Optional

from .models import (
    INFO,
    LOW,
    MEDIUM,
    WEAK,
    Finding,
    PEInfo,
    SectionInfo,
)

try:  # pragma: no cover - optional dependency
    import yara  # type: ignore

    YARA_AVAILABLE = True
except Exception:  # pragma: no cover
    yara = None  # type: ignore
    YARA_AVAILABLE = False


DEFAULT_SIGNATURES = Path(__file__).resolve().parent.parent / "signatures" / "builtin.json"


@dataclass
class SignatureHit:
    id: str
    name: str
    kind: str
    pattern: str
    family: str
    severity: str
    confidence: str
    file_offset: Optional[int] = None
    rva: Optional[int] = None
    section: Optional[str] = None
    description: str = ""

    def to_dict(self) -> dict:
        return {
            "id": self.id,
            "name": self.name,
            "kind": self.kind,
            "pattern": self.pattern,
            "family": self.family,
            "severity": self.severity,
            "confidence": self.confidence,
            "file_offset": self.file_offset,
            "file_offset_hex": (
                f"0x{self.file_offset:X}" if self.file_offset is not None else None
            ),
            "rva": self.rva,
            "rva_hex": f"0x{self.rva:X}" if self.rva is not None else None,
            "section": self.section,
            "description": self.description,
        }


@dataclass
class SignatureAnalysis:
    available: bool = False
    builtin_loaded: bool = False
    yara_available: bool = YARA_AVAILABLE
    yara_used: bool = False
    hits: list[SignatureHit] = field(default_factory=list)
    score: float = 0.0
    findings: list[Finding] = field(default_factory=list)
    notes: list[str] = field(default_factory=list)

    def to_dict(self) -> dict:
        return {
            "available": self.available,
            "builtin_loaded": self.builtin_loaded,
            "yara_available": self.yara_available,
            "yara_used": self.yara_used,
            "hits": [hit.to_dict() for hit in self.hits],
            "score": round(self.score, 2),
            "notes": self.notes,
        }


def _load_builtin(path: Path) -> list[dict[str, Any]]:
    try:
        with path.open("r", encoding="utf-8") as handle:
            payload = json.load(handle)
    except Exception:
        return []
    signatures = payload.get("signatures", [])
    return signatures if isinstance(signatures, list) else []


def _scan_section(
    section: SectionInfo,
    signature: dict[str, Any],
    pe: PEInfo,
) -> Optional[SignatureHit]:
    kind = signature.get("type", "bytes")
    pattern = signature.get("pattern", "")
    if not pattern:
        return None
    if kind == "string":
        needle = pattern.encode("ascii", "ignore")
    else:
        try:
            needle = bytes.fromhex(pattern)
        except ValueError:
            return None
    index = pe.find_in_section(section, needle)
    if index is None:
        return None
    return SignatureHit(
        id=signature.get("id", "SIG"),
        name=signature.get("name", "signature"),
        kind=kind,
        pattern=pattern,
        family=signature.get("family", "signature"),
        severity=signature.get("severity", WEAK),
        confidence=signature.get("confidence", LOW),
        file_offset=section.pointer_to_raw_data + index,
        rva=section.virtual_address + index,
        section=section.name,
        description=signature.get("description", ""),
    )


def _run_yara(path: str, rules_file: str, pe: PEInfo) -> list[SignatureHit]:
    hits: list[SignatureHit] = []
    try:
        rules = yara.compile(filepath=rules_file)
        matches = rules.match(path)
    except Exception as exc:  # pragma: no cover - optional
        return hits
    for match in matches:
        hits.append(
            SignatureHit(
                id=f"YARA_{match.rule}",
                name=match.rule,
                kind="yara",
                pattern=match.rule,
                family="signature",
                severity=WEAK,
                confidence=MEDIUM,
                description="YARA rule matched",
            )
        )
    return hits


def analyze_signatures(
    pe: PEInfo,
    *,
    signatures_file: str = "",
    yara_rules_file: str = "",
    scan_ep_section: bool = True,
) -> SignatureAnalysis:
    analysis = SignatureAnalysis()

    signatures: list[dict[str, Any]] = []
    builtin_path = Path(signatures_file) if signatures_file else DEFAULT_SIGNATURES
    if builtin_path.exists():
        signatures = _load_builtin(builtin_path)
        analysis.builtin_loaded = bool(signatures)
    else:
        analysis.notes.append(f"signature file not found: {builtin_path}")

    ep_section = pe.entry_point_section

    for signature in signatures:
        scope = signature.get("scope", "ep")
        if scope == "ep" and ep_section is not None:
            hit = _scan_section(ep_section, signature, pe)
            if hit is not None:
                analysis.hits.append(hit)
        elif scope == "any":
            for section in pe.sections:
                hit = _scan_section(section, signature, pe)
                if hit is not None:
                    analysis.hits.append(hit)
                    break

    if yara_rules_file:
        if YARA_AVAILABLE:
            analysis.yara_used = True
            analysis.hits.extend(_run_yara(pe.path, yara_rules_file, pe))
        else:
            analysis.notes.append(
                "yara-python is not installed; YARA rules were not evaluated"
            )

    analysis.available = True
    # Signatures are weak corroboration: cap the contribution.
    analysis.score = min(1.0, 0.15 * len(analysis.hits))

    if analysis.hits:
        analysis.findings.append(
            Finding(
                id="SIG_MATCHES",
                title="Generic signature matches",
                description=(
                    "Byte/string signatures matched.  They are generic indicators that "
                    "corroborate code analysis; they are never sufficient for a MATCH "
                    "verdict by themselves."
                ),
                severity=WEAK,
                confidence=LOW,
                family="signature",
                module="signatures",
                evidence=", ".join(hit.id for hit in analysis.hits),
                details={"hits": [hit.to_dict() for hit in analysis.hits]},
            )
        )

    return analysis
