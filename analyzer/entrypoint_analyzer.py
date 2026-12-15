"""Entry-point analysis."""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Optional

from .disassembler import Disassembler, InstructionInfo
from .models import (
    INFO,
    LOW,
    MEDIUM,
    WEAK,
    Finding,
    PEInfo,
)


@dataclass
class EntryPointAnalysis:
    entry_point: int
    file_offset: Optional[int]
    section_name: Optional[str]
    section_index: Optional[int]
    section_executable: bool = False
    section_writable: bool = False
    section_is_last: bool = False
    offset_in_section: Optional[int] = None
    distance_to_section_end: Optional[int] = None
    at_section_start: bool = False
    near_section_start: bool = False
    outside_sections: bool = False
    first_instructions: list[InstructionInfo] = field(default_factory=list)
    entry_bytes: bytes = b""
    looks_like_loader_prologue: bool = False
    tls_callbacks: list[int] = field(default_factory=list)
    ep_is_tls_callback: bool = False
    findings: list[Finding] = field(default_factory=list)

    def to_dict(self) -> dict:
        return {
            "entry_point": self.entry_point,
            "entry_point_hex": f"0x{self.entry_point:X}",
            "file_offset": self.file_offset,
            "file_offset_hex": (
                f"0x{self.file_offset:X}" if self.file_offset is not None else None
            ),
            "section": self.section_name,
            "section_index": self.section_index,
            "section_executable": self.section_executable,
            "section_writable": self.section_writable,
            "section_is_last": self.section_is_last,
            "offset_in_section": self.offset_in_section,
            "offset_in_section_hex": (
                f"0x{self.offset_in_section:X}"
                if self.offset_in_section is not None
                else None
            ),
            "distance_to_section_end": self.distance_to_section_end,
            "at_section_start": self.at_section_start,
            "near_section_start": self.near_section_start,
            "outside_sections": self.outside_sections,
            "entry_bytes": self.entry_bytes.hex(),
            "looks_like_loader_prologue": self.looks_like_loader_prologue,
            "tls_callbacks": self.tls_callbacks,
            "ep_is_tls_callback": self.ep_is_tls_callback,
            "first_instructions": [
                {
                    "rva": ins.rva,
                    "rva_hex": f"0x{ins.rva:X}",
                    "text": ins.text(),
                }
                for ins in self.first_instructions
            ],
        }


def analyze_entrypoint(
    pe: PEInfo, *, disassembler: Optional[Disassembler] = None
) -> EntryPointAnalysis:
    analysis = EntryPointAnalysis(
        entry_point=pe.entry_point,
        file_offset=pe.rva_to_offset(pe.entry_point),
        section_name=None,
        section_index=None,
    )
    section = pe.entry_point_section
    if section is None:
        analysis.outside_sections = bool(pe.entry_point)
        if pe.entry_point:
            analysis.findings.append(
                Finding(
                    id="EP_OUTSIDE_SECTIONS",
                    title="Entry point is outside every section",
                    description=(
                        "AddressOfEntryPoint does not fall inside any declared section.  "
                        "This is malformed or deliberately hidden and makes the entry-point "
                        "analysis unreliable."
                    ),
                    severity=WEAK,
                    confidence=MEDIUM,
                    family="entrypoint_anomaly",
                    module="entrypoint",
                    rva=pe.entry_point,
                    file_offset=analysis.file_offset,
                    evidence=f"EP RVA 0x{pe.entry_point:X} is not covered by any section",
                )
            )
        return analysis

    analysis.section_name = section.name
    analysis.section_index = section.index
    analysis.section_executable = section.is_executable
    analysis.section_writable = section.is_writable
    analysis.section_is_last = section.index == len(pe.sections) - 1
    analysis.offset_in_section = pe.entry_point - section.virtual_address
    analysis.distance_to_section_end = max(
        0, section.rva_end - pe.entry_point
    )
    analysis.at_section_start = analysis.offset_in_section <= 0x20
    analysis.near_section_start = analysis.offset_in_section <= 0x200

    # First bytes / instructions at the entry point.
    delta = analysis.offset_in_section
    if 0 <= delta < len(section.data):
        analysis.entry_bytes = bytes(section.data[delta : delta + 64])
    if disassembler is not None and disassembler.available:
        data, start = disassembler.section_bytes(
            section, pe.entry_point, limit=0x400
        )
        analysis.first_instructions = disassembler.disasm(data, start, count=20)
        texts = [ins.text() for ins in analysis.first_instructions[:10]]
        lowered = " ".join(texts).lower()
        analysis.looks_like_loader_prologue = (
            ("pushfq" in lowered or "pushfd" in lowered)
            and ("push" in lowered)
            and ("sub rsp" in lowered or "sub esp" in lowered)
            and ("gs:" in lowered or "fs:" in lowered)
        )

    analysis.tls_callbacks = list(pe.tls.callback_rvas) if pe.tls.present else []
    analysis.ep_is_tls_callback = pe.entry_point in analysis.tls_callbacks

    analysis.findings.append(
        Finding(
            id="EP_LOCATION",
            title="Entry point location",
            description=(
                "The entry point is described by its section, offset and first "
                "instructions.  This is informational context for the structural rules."
            ),
            severity=INFO,
            confidence=MEDIUM,
            family="entrypoint_info",
            module="entrypoint",
            rva=pe.entry_point,
            file_offset=analysis.file_offset,
            section=section.name,
            evidence=(
                f"EP RVA 0x{pe.entry_point:X} in {section.name}, offset "
                f"0x{analysis.offset_in_section:X}, section flags "
                f"{section.flags_text()}, entropy {section.entropy:.4f}"
            ),
            details=analysis.to_dict(),
        )
    )

    if not section.is_executable:
        analysis.findings.append(
            Finding(
                id="EP_NON_EXECUTABLE",
                title="Entry point is in a non-executable section",
                description=(
                    "The section containing AddressOfEntryPoint is not marked executable.  "
                    "This is inconsistent with normal PE loading and suggests a malformed "
                    "or deliberately obfuscated file."
                ),
                severity=WEAK,
                confidence=MEDIUM,
                family="entrypoint_anomaly",
                module="entrypoint",
                rva=pe.entry_point,
                file_offset=analysis.file_offset,
                section=section.name,
                evidence=f"Section {section.name} characteristics 0x{section.characteristics:X}",
            )
        )

    if analysis.ep_is_tls_callback:
        analysis.findings.append(
            Finding(
                id="EP_TLS_CALLBACK",
                title="Entry point is also a TLS callback",
                description=(
                    "AddressOfEntryPoint equals one of the TLS callback addresses.  TLS "
                    "callbacks are legitimate, but this overlap is useful context when "
                    "reasoning about additional execution paths."
                ),
                severity=INFO,
                confidence=MEDIUM,
                family="tls",
                module="entrypoint",
                rva=pe.entry_point,
                file_offset=analysis.file_offset,
                section=section.name,
                evidence=(
                    f"TLS callbacks: "
                    + ", ".join(f"0x{rva:X}" for rva in analysis.tls_callbacks)
                ),
                details={"tls_callbacks": analysis.tls_callbacks},
            )
        )
    elif analysis.tls_callbacks:
        analysis.findings.append(
            Finding(
                id="EP_TLS_PRESENT",
                title="TLS callbacks present",
                description=(
                    "The file has TLS callbacks.  This is a normal PE feature used by "
                    "CRT startup and some security tools; it is informational unless the "
                    "callbacks point into suspicious code."
                ),
                severity=INFO,
                confidence=MEDIUM,
                family="tls",
                module="entrypoint",
                evidence=(
                    "TLS callbacks: "
                    + ", ".join(f"0x{rva:X}" for rva in analysis.tls_callbacks)
                ),
                details={"tls_callbacks": analysis.tls_callbacks},
            )
        )

    return analysis
