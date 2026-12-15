"""Section-level structural analysis."""

from __future__ import annotations

import re
from dataclasses import dataclass, field
from typing import Optional

from .disassembler import Disassembler
from .entropy_analyzer import (
    ISLAND_SCAN_LIMIT,
    compression_ratio,
    find_low_entropy_islands,
    is_near_random,
    shannon_entropy,
)
from .models import (
    INFO,
    LOW,
    MEDIUM,
    STRONG,
    WEAK,
    Finding,
    PEInfo,
    SectionInfo,
)


RANDOM_SECTION_NAME = re.compile(r"^\.?[a-z0-9]{5,10}$")


@dataclass
class CodeIsland:
    file_offset: int
    rva: int
    size: int
    entropy: float
    compression_ratio: float
    valid_code: bool = False
    function_like: bool = False
    referenced: bool = False

    def to_dict(self) -> dict:
        return {
            "file_offset": self.file_offset,
            "file_offset_hex": f"0x{self.file_offset:X}",
            "rva": self.rva,
            "rva_hex": f"0x{self.rva:X}",
            "size": self.size,
            "entropy": round(self.entropy, 4),
            "compression_ratio": round(self.compression_ratio, 4),
            "valid_code": self.valid_code,
            "function_like": self.function_like,
            "referenced": self.referenced,
        }


@dataclass
class SectionAnalysis:
    sections: list[SectionInfo] = field(default_factory=list)
    ep_section: Optional[SectionInfo] = None
    last_section: Optional[SectionInfo] = None
    last_section_is_executable: bool = False
    ep_in_last_section: bool = False
    ep_in_later_executable_section: bool = False
    earlier_executable_sections: list[str] = field(default_factory=list)
    ep_at_section_start: bool = False
    appended_like: bool = False
    appended_score: float = 0.0
    appended_details: dict = field(default_factory=dict)
    random_filler: bool = False
    random_filler_details: dict = field(default_factory=dict)
    hidden_islands: list[CodeIsland] = field(default_factory=list)
    rwx_sections: list[str] = field(default_factory=list)
    high_entropy_sections: list[dict] = field(default_factory=list)
    rva_overlaps: list[tuple[str, str]] = field(default_factory=list)
    raw_overlaps: list[tuple[str, str]] = field(default_factory=list)
    # True when a very large high-entropy section was scanned only at the
    # head and tail.  Callers must not turn such a result into CLEAN.
    island_scan_sampled: bool = False
    findings: list[Finding] = field(default_factory=list)
    notes: list[str] = field(default_factory=list)

    def to_dict(self) -> dict:
        return {
            "sections": [
                {
                    "name": s.name,
                    "index": s.index,
                    "flags": s.flags_text(),
                    "entropy": round(s.entropy, 4),
                    "virtual_address": s.virtual_address,
                    "virtual_size": s.virtual_size,
                    "pointer_to_raw_data": s.pointer_to_raw_data,
                    "size_of_raw_data": s.size_of_raw_data,
                    "characteristics": s.characteristics,
                }
                for s in self.sections
            ],
            "ep_section": self.ep_section.name if self.ep_section else None,
            "last_section": self.last_section.name if self.last_section else None,
            "ep_in_last_section": self.ep_in_last_section,
            "ep_in_later_executable_section": self.ep_in_later_executable_section,
            "earlier_executable_sections": self.earlier_executable_sections,
            "ep_at_section_start": self.ep_at_section_start,
            "appended_like": self.appended_like,
            "appended_score": round(self.appended_score, 2),
            "appended_details": self.appended_details,
            "random_filler": self.random_filler,
            "random_filler_details": self.random_filler_details,
            "hidden_islands": [island.to_dict() for island in self.hidden_islands],
            "rwx_sections": self.rwx_sections,
            "high_entropy_sections": self.high_entropy_sections,
            "rva_overlaps": self.rva_overlaps,
            "raw_overlaps": self.raw_overlaps,
            "island_scan_sampled": self.island_scan_sampled,
            "notes": self.notes,
        }


def _overlaps(sections: list[SectionInfo]) -> tuple[list[tuple[str, str]], list[tuple[str, str]]]:
    rva: list[tuple[str, str]] = []
    raw: list[tuple[str, str]] = []
    for i, first in enumerate(sections):
        for second in sections[i + 1 :]:
            if first.rva_start < second.rva_end and second.rva_start < first.rva_end:
                rva.append((first.name, second.name))
            if (
                first.size_of_raw_data
                and second.size_of_raw_data
                and first.raw_start < second.raw_end
                and second.raw_start < first.raw_end
            ):
                raw.append((first.name, second.name))
    return rva, raw


def _looks_like_prologue(
    disassembler: Disassembler, section: SectionInfo, rva: int
) -> bool:
    data, start = disassembler.section_bytes(section, rva, limit=32)
    if not data:
        return False
    instructions = disassembler.disasm(data, start, count=1)
    if not instructions:
        return False
    first = instructions[0]
    if first.mnemonic == "endbr64":
        return True
    if first.mnemonic == "push" and "bp" in first.op_str:
        return True
    if first.mnemonic == "mov" and first.op_str.replace(" ", "") in (
        "rbp,rsp",
        "ebp,esp",
    ):
        return True
    if first.mnemonic == "sub" and ("rsp" in first.op_str or "esp" in first.op_str):
        return True
    return False


def analyze_sections(
    pe: PEInfo,
    *,
    disassembler: Optional[Disassembler] = None,
    detect_islands: bool = True,
) -> SectionAnalysis:
    analysis = SectionAnalysis(sections=pe.sections)
    if not pe.is_pe or not pe.sections:
        return analysis

    analysis.ep_section = pe.entry_point_section
    analysis.last_section = pe.last_section()
    analysis.last_section_is_executable = bool(
        analysis.last_section and analysis.last_section.is_executable
    )
    analysis.ep_in_last_section = bool(
        analysis.ep_section is not None
        and analysis.last_section is not None
        and analysis.ep_section.index == analysis.last_section.index
    )
    if analysis.ep_section is not None:
        analysis.ep_at_section_start = (
            pe.entry_point - analysis.ep_section.virtual_address
        ) <= 0x20
        analysis.earlier_executable_sections = [
            section.name
            for section in pe.sections
            if section.is_executable
            and section.virtual_address < analysis.ep_section.virtual_address
        ]
        analysis.ep_in_later_executable_section = bool(
            analysis.ep_section.is_executable
            and analysis.earlier_executable_sections
            and not analysis.ep_in_last_section
        )

    analysis.rva_overlaps, analysis.raw_overlaps = _overlaps(pe.sections)

    for section in pe.sections:
        if section.is_rwx:
            analysis.rwx_sections.append(section.name)
        if section.entropy >= 7.2 and section.size_of_raw_data >= 4096:
            analysis.high_entropy_sections.append(
                {
                    "name": section.name,
                    "entropy": round(section.entropy, 4),
                    "size": section.size_of_raw_data,
                    "executable": section.is_executable,
                    "writable": section.is_writable,
                }
            )

    # ---- appended-last-section heuristic -----------------------------
    last = analysis.last_section
    ep_section = analysis.ep_section
    if last is not None and ep_section is not None:
        previous = pe.sections[:-1]
        previous_raw_end = max((s.raw_end for s in previous), default=0)
        contiguous = (
            last.size_of_raw_data > 0
            and last.pointer_to_raw_data >= max(pe.size_of_headers, 1)
            and last.pointer_to_raw_data >= previous_raw_end
            and last.pointer_to_raw_data - previous_raw_end <= 0x1000
        )
        ends_at_eof = (
            last.raw_end >= pe.size - 0x1000
            and last.raw_end <= pe.size
        )
        high_entropy = last.entropy >= 7.2
        details = {
            "last_section": last.name,
            "last_section_executable": last.is_executable,
            "last_section_writable": last.is_writable,
            "last_section_rwx": last.is_rwx,
            "ep_in_last_section": analysis.ep_in_last_section,
            "ep_at_section_start": analysis.ep_at_section_start,
            "raw_contiguous_with_previous": contiguous,
            "previous_raw_end": previous_raw_end,
            "last_raw_start": last.pointer_to_raw_data,
            "last_raw_end": last.raw_end,
            "file_size": pe.size,
            "ends_at_eof": ends_at_eof,
            "high_entropy": high_entropy,
            "entropy": round(last.entropy, 4),
        }
        score = 0.0
        if last.is_executable and analysis.ep_in_last_section:
            score += 0.3
        if analysis.ep_in_last_section and analysis.ep_at_section_start:
            score += 0.2
        if contiguous and ends_at_eof:
            score += 0.2
        if high_entropy:
            score += 0.2
        if last.is_rwx:
            score += 0.1
        analysis.appended_score = min(1.0, score)
        analysis.appended_like = score >= 0.7
        analysis.appended_details = details

        if analysis.ep_in_last_section:
            analysis.findings.append(
                Finding(
                    id="SEC_EP_IN_LAST",
                    title="Entry point is inside the last executable section",
                    description=(
                        "AddressOfEntryPoint falls inside the final section.  This is "
                        "common for appended loaders, but also for some packers and "
                        "legitimate wrappers, so it is not sufficient on its own."
                    ),
                    severity=INFO,
                    confidence=MEDIUM,
                    family="entrypoint_anomaly",
                    module="sections",
                    rva=pe.entry_point,
                    file_offset=pe.rva_to_offset(pe.entry_point),
                    section=last.name,
                    evidence=(
                        f"EP RVA 0x{pe.entry_point:X} is in section {last.name} "
                        f"(last of {len(pe.sections)})"
                    ),
                    details=details,
                )
            )
        if analysis.appended_like:
            analysis.findings.append(
                Finding(
                    id="SEC_APPENDED_LIKE",
                    title="Last section looks appended and contains the entry point",
                    description=(
                        "The final executable section starts after the previous section's "
                        "raw data, reaches the end of the file, contains the entry point "
                        "at its beginning and has high entropy.  This is the structural "
                        "shape of an appended loader; it is not proof of a particular "
                        "modifier."
                    ),
                    severity=WEAK,
                    confidence=MEDIUM,
                    family="appended_section",
                    module="sections",
                    rva=last.virtual_address,
                    file_offset=last.pointer_to_raw_data,
                    section=last.name,
                    evidence=(
                        f"last section {last.name}: raw 0x{last.pointer_to_raw_data:X}"
                        f"-0x{last.raw_end:X}, file size 0x{pe.size:X}, "
                        f"entropy {last.entropy:.4f}, EP in section={analysis.ep_in_last_section}"
                    ),
                    details=details,
                )
            )

    # A loader may be placed in a new executable section that is followed by
    # ordinary data sections.  The old "last section" heuristic does not see
    # that shape, so report the layout explicitly.  The layout itself is not
    # scored here: many legitimate binaries have more than one code section.
    # The detection layer only scores the narrow variant where the entry
    # point also starts the later executable section (see detection/rules.py).
    if analysis.ep_in_later_executable_section and ep_section is not None:
        analysis.findings.append(
            Finding(
                id="SEC_EP_IN_LATER_CODE",
                title="Entry point is in an executable section after earlier code",
                description=(
                    "AddressOfEntryPoint falls in an executable section that is "
                    "located after at least one earlier executable section.  A "
                    "loader can be appended there without creating a new final "
                    "section; this finding records the layout but is informational."
                ),
                severity=WEAK,
                confidence=MEDIUM,
                family="entrypoint_anomaly",
                module="sections",
                rva=pe.entry_point,
                file_offset=pe.rva_to_offset(pe.entry_point),
                section=ep_section.name,
                evidence=(
                    f"EP section {ep_section.name} at RVA "
                    f"0x{ep_section.virtual_address:X}; earlier executable "
                    f"sections: {', '.join(analysis.earlier_executable_sections)}"
                ),
                details={
                    "ep_section": ep_section.name,
                    "ep_section_rva": ep_section.virtual_address,
                    "ep_at_section_start": analysis.ep_at_section_start,
                    "earlier_executable_sections": analysis.earlier_executable_sections,
                },
            )
        )

    # ---- random filler + hidden code islands -------------------------
    if ep_section is not None and ep_section.data:
        # A hidden code island can only be hidden inside a high-entropy
        # (appended / encrypted) section.  Scanning a normal 200 MB .text
        # window-by-window would dominate the scan time, so skip it when the
        # section is ordinary code.
        islands = []
        if ep_section.entropy >= 7.2:
            if len(ep_section.data) > ISLAND_SCAN_LIMIT:
                analysis.island_scan_sampled = True
                analysis.notes.append(
                    "hidden-island scan was limited to the head and tail of a "
                    f"{len(ep_section.data)}-byte high-entropy section"
                )
            islands = find_low_entropy_islands(
                ep_section.data, window=256, threshold=7.0, min_size=256
            )
        if islands and islands[0].offset <= 0x100:
            first = islands[0]
            tail_start = first.offset + first.size
            tail = ep_section.data[tail_start:]
            tail_entropy = shannon_entropy(tail) if len(tail) >= 0x10000 else 0.0
            tail_ratio = (
                compression_ratio(tail) if len(tail) >= 0x10000 else 0.0
            )
            if (
                len(tail) >= 0x10000
                and tail_entropy >= 7.9
                and tail_ratio >= 0.95
            ):
                analysis.random_filler = True
                analysis.random_filler_details = {
                    "section": ep_section.name,
                    "code_prefix_size": tail_start,
                    "tail_offset": tail_start,
                    "tail_size": len(tail),
                    "tail_entropy": round(tail_entropy, 4),
                    "tail_compression_ratio": round(tail_ratio, 4),
                }
                analysis.findings.append(
                    Finding(
                        id="SEC_RANDOM_FILLER",
                        title="Large near-random filler follows the entry-point code",
                        description=(
                            "The section containing the entry point has a small code prefix "
                            "followed by a large, incompressible near-random tail.  This can "
                            "be encrypted data, a large resource, or deliberate padding; it "
                            "is reported as context, not as proof."
                        ),
                        severity=WEAK,
                        confidence=MEDIUM,
                        family="filler",
                        module="sections",
                        rva=ep_section.virtual_address + tail_start,
                        file_offset=ep_section.pointer_to_raw_data + tail_start,
                        section=ep_section.name,
                        evidence=(
                            f"{len(tail)} bytes after offset 0x{tail_start:X} with "
                            f"entropy {tail_entropy:.4f} and compression ratio "
                            f"{tail_ratio:.4f}"
                        ),
                        details=analysis.random_filler_details,
                    )
                )

        if detect_islands:
            for island in islands:
                if island.offset <= 0x100:
                    continue
                if island.size < 512:
                    continue
                # Entropy windows are coarse; move the start to the first
                # function-like byte so the island is validated as real code.
                refined_offset = island.offset
                if disassembler is not None and disassembler.available:
                    limit = min(0x100, island.size)
                    fallback: Optional[int] = None
                    for delta in range(0, limit):
                        candidate = island.offset + delta
                        candidate_rva = ep_section.virtual_address + candidate
                        if not disassembler.is_function_like_at(
                            ep_section, candidate_rva
                        ):
                            continue
                        if fallback is None:
                            fallback = candidate
                        if _looks_like_prologue(
                            disassembler, ep_section, candidate_rva
                        ):
                            refined_offset = candidate
                            break
                    else:
                        if fallback is not None:
                            refined_offset = fallback
                rva = ep_section.virtual_address + refined_offset
                code_island = CodeIsland(
                    file_offset=ep_section.pointer_to_raw_data + refined_offset,
                    rva=rva,
                    size=island.size - (refined_offset - island.offset),
                    entropy=island.entropy,
                    compression_ratio=island.compression_ratio,
                )
                if disassembler is not None and disassembler.available:
                    code_island.valid_code = disassembler.is_valid_code_at(
                        ep_section, rva, min_instructions=6
                    )
                    code_island.function_like = disassembler.is_function_like_at(
                        ep_section, rva
                    )
                analysis.hidden_islands.append(code_island)

            if analysis.hidden_islands:
                best = max(
                    analysis.hidden_islands,
                    key=lambda item: (item.valid_code, item.size),
                )
                analysis.findings.append(
                    Finding(
                        id="SEC_HIDDEN_ISLAND",
                        title="Low-entropy code-like island inside a high-entropy section",
                        description=(
                            "A compact low-entropy region was found inside the "
                            "entry-point section's random-looking data.  Such islands can "
                            "hide a handler or a second stage; the finding is structural "
                            "and its confidence depends on disassembly validation."
                        ),
                        severity=WEAK,
                        confidence=MEDIUM if best.valid_code else LOW,
                        family="hidden_island",
                        module="sections",
                        rva=best.rva,
                        file_offset=best.file_offset,
                        section=ep_section.name,
                        evidence=(
                            f"{len(analysis.hidden_islands)} island(s); largest/valid "
                            f"island at RVA 0x{best.rva:X}, size {best.size}, "
                            f"entropy {best.entropy:.4f}, valid_code={best.valid_code}"
                        ),
                        details={
                            "islands": [item.to_dict() for item in analysis.hidden_islands]
                        },
                    )
                )

    # ---- per-section findings ---------------------------------------
    if analysis.rwx_sections:
        analysis.findings.append(
            Finding(
                id="SEC_RWX",
                title="Read-write-execute section(s) present",
                description=(
                    "One or more sections are simultaneously readable, writable and "
                    "executable.  JIT engines and unpackers also do this, so it is a weak "
                    "signal."
                ),
                severity=WEAK,
                confidence=LOW,
                family="section_permissions",
                module="sections",
                evidence="RWX sections: " + ", ".join(analysis.rwx_sections),
                details={"sections": analysis.rwx_sections},
            )
        )
    if analysis.high_entropy_sections:
        analysis.findings.append(
            Finding(
                id="SEC_HIGH_ENTROPY",
                title="High-entropy section(s) present",
                description=(
                    "High entropy can indicate compression, encryption or random padding, "
                    "but legitimate resources and installers also contain such data.  It "
                    "is not treated as proof of modification."
                ),
                severity=WEAK,
                confidence=LOW,
                family="entropy",
                module="sections",
                evidence=", ".join(
                    f"{item['name']} ({item['entropy']:.4f})"
                    for item in analysis.high_entropy_sections
                ),
                details={"sections": analysis.high_entropy_sections},
            )
        )
    if analysis.rva_overlaps or analysis.raw_overlaps:
        analysis.findings.append(
            Finding(
                id="SEC_OVERLAP",
                title="Overlapping section ranges",
                description=(
                    "Sections overlap in RVA or file space.  This is a malformed or "
                    "deliberately obfuscated layout and reduces confidence in all other "
                    "structural conclusions."
                ),
                severity=WEAK,
                confidence=MEDIUM,
                family="section_layout",
                module="sections",
                evidence=(
                    f"RVA overlaps: {analysis.rva_overlaps}; "
                    f"raw overlaps: {analysis.raw_overlaps}"
                ),
                details={
                    "rva_overlaps": analysis.rva_overlaps,
                    "raw_overlaps": analysis.raw_overlaps,
                },
            )
        )

    # Non-standard names are informational only.  The name is deliberately
    # never used as a detection requirement.
    odd_names = [
        section.name
        for section in pe.sections
        if RANDOM_SECTION_NAME.match(section.name)
        and section.name.lower()
        not in {
            ".text", ".rdata", ".data", ".rsrc", ".reloc", ".pdata", ".xdata",
            ".idata", ".tls", ".bss", ".debug", ".fptable",
        }
    ]
    if odd_names:
        analysis.findings.append(
            Finding(
                id="SEC_ODD_NAME",
                title="Non-standard section name(s)",
                description=(
                    "Some section names do not match common toolchain names.  This is "
                    "informational only and is never used as a required signature."
                ),
                severity=INFO,
                confidence=LOW,
                family="section_names",
                module="sections",
                evidence=", ".join(odd_names),
                details={"names": odd_names},
            )
        )

    # VirtualSize / raw-size mismatches that are too large to be alignment.
    for section in pe.sections:
        if section.size_of_raw_data and section.virtual_size:
            if section.virtual_size > section.size_of_raw_data + 0x10000:
                analysis.notes.append(
                    f"{section.name}: VirtualSize exceeds raw data by "
                    f"0x{section.virtual_size - section.size_of_raw_data:X} bytes"
                )
            elif section.size_of_raw_data > section.virtual_size + 0x10000:
                analysis.notes.append(
                    f"{section.name}: raw data exceeds VirtualSize by "
                    f"0x{section.size_of_raw_data - section.virtual_size:X} bytes"
                )

    return analysis
