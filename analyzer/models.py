"""Shared data models for HolyCheck Detector.

The project deliberately keeps analysis results as plain dataclasses so that
modules can be enabled/disabled and reports can be serialised without pulling
in any GUI or framework dependency.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any, Optional


# Severity levels used by the rule/scoring layer.
INFO = "INFO"
WEAK = "WEAK"
STRONG = "STRONG"
MATCH = "MATCH"

# Confidence labels.  Numeric confidence is kept alongside the label where a
# module can estimate it; the label is what the report shows.
LOW = "low"
MEDIUM = "medium"
HIGH = "high"


@dataclass
class SectionInfo:
    index: int
    name: str
    raw_name: bytes
    virtual_address: int
    virtual_size: int
    pointer_to_raw_data: int
    size_of_raw_data: int
    characteristics: int
    entropy: float
    # ``data`` is a zero-copy ``memoryview`` into the file mapping when the
    # parser uses mmap, or ``bytes`` for synthetic sections.  It is cleared
    # after analysis so batch results do not retain section contents.
    data: Any = b""
    data_truncated: bool = False
    warnings: list[str] = field(default_factory=list)

    # ---- basic flags -------------------------------------------------
    @property
    def is_executable(self) -> bool:
        return bool(self.characteristics & 0x20000000)

    @property
    def is_writable(self) -> bool:
        return bool(self.characteristics & 0x80000000)

    @property
    def is_readable(self) -> bool:
        return bool(self.characteristics & 0x40000000)

    @property
    def is_code(self) -> bool:
        return bool(self.characteristics & 0x00000020)

    @property
    def is_initialized_data(self) -> bool:
        return bool(self.characteristics & 0x00000040)

    @property
    def is_uninitialized_data(self) -> bool:
        return bool(self.characteristics & 0x00000080)

    @property
    def is_rwx(self) -> bool:
        return self.is_readable and self.is_writable and self.is_executable

    # ---- ranges ------------------------------------------------------
    @property
    def rva_start(self) -> int:
        return self.virtual_address

    @property
    def rva_end(self) -> int:
        span = self.virtual_size or self.size_of_raw_data
        return self.virtual_address + span

    @property
    def raw_start(self) -> int:
        return self.pointer_to_raw_data

    @property
    def raw_end(self) -> int:
        return self.pointer_to_raw_data + self.size_of_raw_data

    def contains_rva(self, rva: int) -> bool:
        return self.rva_start <= rva < self.rva_end

    def contains_raw_offset(self, offset: int) -> bool:
        return self.raw_start <= offset < self.raw_end

    def rva_to_offset(self, rva: int) -> Optional[int]:
        if not self.contains_rva(rva):
            return None
        delta = rva - self.virtual_address
        if delta >= self.size_of_raw_data:
            return None
        return self.pointer_to_raw_data + delta

    def offset_to_rva(self, offset: int) -> Optional[int]:
        if not self.contains_raw_offset(offset):
            return None
        return self.virtual_address + (offset - self.pointer_to_raw_data)

    def virtual_tail_size(self) -> int:
        """Bytes that exist only in memory (VirtualSize > SizeOfRawData)."""
        return max(0, self.virtual_size - self.size_of_raw_data)

    def flags_text(self) -> str:
        flags = []
        if self.is_readable:
            flags.append("R")
        if self.is_writable:
            flags.append("W")
        if self.is_executable:
            flags.append("X")
        return "".join(flags) or "-"

    @classmethod
    def from_dict(cls, payload: dict[str, Any]) -> "SectionInfo":
        return cls(
            index=payload.get("index", 0),
            name=payload.get("name", "<unnamed>"),
            raw_name=b"",
            virtual_address=payload.get("virtual_address", 0),
            virtual_size=payload.get("virtual_size", 0),
            pointer_to_raw_data=payload.get("pointer_to_raw_data", 0),
            size_of_raw_data=payload.get("size_of_raw_data", 0),
            characteristics=payload.get("characteristics", 0),
            entropy=payload.get("entropy", 0.0),
            data=b"",
            data_truncated=payload.get("data_truncated", False),
            warnings=list(payload.get("warnings", [])),
        )


@dataclass
class ImportEntry:
    dll: str
    name: Optional[str]
    ordinal: Optional[int]
    iat_rva: Optional[int] = None
    hint: Optional[int] = None


@dataclass
class ExportEntry:
    name: Optional[str]
    ordinal: Optional[int]
    address_rva: Optional[int]
    forwarder: Optional[str] = None


@dataclass
class TLSInfo:
    present: bool = False
    directory_rva: Optional[int] = None
    directory_offset: Optional[int] = None
    callbacks_va: Optional[int] = None
    callback_rvas: list[int] = field(default_factory=list)
    raw_callbacks: list[int] = field(default_factory=list)
    warnings: list[str] = field(default_factory=list)


@dataclass
class PEInfo:
    path: str
    size: int
    sha256: str
    md5: str
    is_pe: bool = False
    parse_errors: list[str] = field(default_factory=list)
    warnings: list[str] = field(default_factory=list)

    # COFF / optional header
    machine: int = 0
    arch: str = "unknown"
    is_64: bool = False
    number_of_sections: int = 0
    timestamp: int = 0
    file_characteristics: int = 0
    optional_header_magic: int = 0
    image_base: int = 0
    entry_point: int = 0
    size_of_image: int = 0
    size_of_headers: int = 0
    section_alignment: int = 0
    file_alignment: int = 0
    checksum: int = 0
    subsystem: int = 0
    dll_characteristics: int = 0

    sections: list[SectionInfo] = field(default_factory=list)
    data_directories: list[dict[str, Any]] = field(default_factory=list)

    imports: dict[str, list[str]] = field(default_factory=dict)
    import_entries: list[ImportEntry] = field(default_factory=list)
    exports: list[ExportEntry] = field(default_factory=list)
    tls: TLSInfo = field(default_factory=TLSInfo)
    certificate_offset: Optional[int] = None
    certificate_size: int = 0
    overlay_offset: Optional[int] = None
    overlay_size: int = 0
    overlay_entropy: float = 0.0
    has_clr: bool = False
    clr_rva: Optional[int] = None
    has_resources: bool = False
    has_debug: bool = False
    has_relocations: bool = False
    has_load_config: bool = False
    header_bytes: bytes = b""

    # Backing file mapping (mmap or bytes).  Never serialised; closed after
    # the file has been analysed.
    file_buffer: Any = field(default=None, repr=False, compare=False)

    pefile_available: bool = False
    lief_available: bool = False
    lief_notes: list[str] = field(default_factory=list)

    # ---- helpers -----------------------------------------------------
    @property
    def entry_point_section(self) -> Optional[SectionInfo]:
        return self.section_by_rva(self.entry_point)

    def section_by_rva(self, rva: int) -> Optional[SectionInfo]:
        for section in self.sections:
            if section.contains_rva(rva):
                return section
        return None

    def section_by_offset(self, offset: int) -> Optional[SectionInfo]:
        for section in self.sections:
            if section.contains_raw_offset(offset):
                return section
        return None

    def rva_to_offset(self, rva: int) -> Optional[int]:
        section = self.section_by_rva(rva)
        if section is None:
            return None
        return section.rva_to_offset(rva)

    def offset_to_rva(self, offset: int) -> Optional[int]:
        section = self.section_by_offset(offset)
        if section is None:
            return None
        return section.offset_to_rva(offset)

    def va_to_rva(self, va: int) -> Optional[int]:
        rva = va - self.image_base
        if rva < 0:
            return None
        return rva

    def rva_to_va(self, rva: int) -> int:
        return self.image_base + rva

    def import_names(self) -> set[str]:
        names: set[str] = set()
        for values in self.imports.values():
            names.update(values)
        return names

    def import_iat_rvas(self) -> dict[int, ImportEntry]:
        result: dict[int, ImportEntry] = {}
        for entry in self.import_entries:
            if entry.iat_rva is None:
                continue
            # ``ImportEntry.iat_rva`` is an RVA in the model.  Older cache
            # entries and a few third-party producers may still carry the
            # virtual address, so normalise defensively.
            key = entry.iat_rva
            if self.image_base and key >= self.image_base:
                key -= self.image_base
            result[key] = entry
        return result

    def section_names(self) -> list[str]:
        return [section.name for section in self.sections]

    def last_section(self) -> Optional[SectionInfo]:
        return self.sections[-1] if self.sections else None

    def last_executable_section(self) -> Optional[SectionInfo]:
        for section in reversed(self.sections):
            if section.is_executable:
                return section
        return None

    def data_directory(self, index: int) -> Optional[dict[str, Any]]:
        for entry in self.data_directories:
            if entry.get("index") == index:
                return entry
        return None

    def find_in_section(
        self, section: SectionInfo, needle: bytes, *, limit: Optional[int] = None
    ) -> Optional[int]:
        """Return the section-relative offset of ``needle`` or ``None``.

        The search runs over the file mapping directly, so a multi-hundred-
        megabyte section is never copied into a Python ``bytes`` object.
        """
        if not needle:
            return None
        start = section.pointer_to_raw_data
        size = section.size_of_raw_data if limit is None else min(
            section.size_of_raw_data, limit
        )
        if size <= 0:
            return None
        end = start + size
        buffer = self.file_buffer
        if buffer is not None:
            try:
                index = buffer.find(needle, start, min(end, len(buffer)))
            except (AttributeError, TypeError, ValueError):
                index = -1
            if index >= 0:
                return index - start
            # A mapped buffer was searched successfully; do not fall back to
            # the (possibly truncated) section view.
            return None
        data = section.data
        if not data:
            return None
        try:
            index = data.find(needle)
        except AttributeError:
            index = bytes(data).find(needle)
        return index if index >= 0 else None

    def close_buffer(self) -> None:
        """Release the file mapping (safe to call more than once)."""
        buffer = self.file_buffer
        self.file_buffer = None
        if buffer is not None and hasattr(buffer, "close"):
            try:
                buffer.close()
            except (BufferError, ValueError):
                # A live memoryview keeps the mapping alive; the garbage
                # collector will close it once the view is released.
                pass

    @classmethod
    def from_dict(cls, payload: dict[str, Any]) -> "PEInfo":
        tls_payload = payload.get("tls") or {}
        pe = cls(
            path="",
            size=0,
            sha256="",
            md5="",
            is_pe=payload.get("is_pe", False),
            parse_errors=list(payload.get("parse_errors", [])),
            warnings=list(payload.get("warnings", [])),
            machine=payload.get("machine", 0),
            arch=payload.get("arch", "unknown"),
            is_64=payload.get("is_64", False),
            number_of_sections=payload.get("number_of_sections", 0),
            timestamp=payload.get("timestamp", 0),
            file_characteristics=payload.get("file_characteristics", 0),
            image_base=payload.get("image_base", 0),
            entry_point=payload.get("entry_point", 0),
            size_of_image=payload.get("size_of_image", 0),
            size_of_headers=payload.get("size_of_headers", 0),
            checksum=payload.get("checksum", 0),
            subsystem=payload.get("subsystem", 0),
            dll_characteristics=payload.get("dll_characteristics", 0),
            sections=[
                SectionInfo.from_dict(item)
                for item in payload.get("sections", [])
                if isinstance(item, dict)
            ],
            imports={
                str(dll): list(names)
                for dll, names in (payload.get("imports") or {}).items()
            },
            import_entries=[
                ImportEntry(
                    dll=item.get("dll", ""),
                    name=item.get("name"),
                    ordinal=item.get("ordinal"),
                    iat_rva=item.get("iat_rva"),
                    hint=item.get("hint"),
                )
                for item in payload.get("import_entries", [])
                if isinstance(item, dict)
            ],
            exports=[
                ExportEntry(
                    name=item.get("name"),
                    ordinal=item.get("ordinal"),
                    address_rva=item.get("address_rva"),
                    forwarder=item.get("forwarder"),
                )
                for item in payload.get("exports", [])
                if isinstance(item, dict)
            ],
            tls=TLSInfo(
                present=tls_payload.get("present", False),
                directory_rva=tls_payload.get("directory_rva"),
                callbacks_va=tls_payload.get("callbacks_va"),
                callback_rvas=list(tls_payload.get("callback_rvas", [])),
                warnings=list(tls_payload.get("warnings", [])),
            ),
            certificate_offset=payload.get("certificate_offset"),
            certificate_size=payload.get("certificate_size", 0),
            overlay_offset=payload.get("overlay_offset"),
            overlay_size=payload.get("overlay_size", 0),
            overlay_entropy=payload.get("overlay_entropy", 0.0),
            has_clr=payload.get("has_clr", False),
            clr_rva=payload.get("clr_rva"),
            has_resources=payload.get("has_resources", False),
            has_debug=payload.get("has_debug", False),
            has_relocations=payload.get("has_relocations", False),
            has_load_config=payload.get("has_load_config", False),
            pefile_available=payload.get("pefile_available", False),
            lief_available=payload.get("lief_available", False),
            lief_notes=list(payload.get("lief_notes", [])),
        )
        return pe


@dataclass
class Finding:
    id: str
    title: str
    description: str
    severity: str = INFO
    confidence: str = MEDIUM
    family: str = "general"
    module: str = "unknown"
    rva: Optional[int] = None
    file_offset: Optional[int] = None
    section: Optional[str] = None
    evidence: str = ""
    details: dict[str, Any] = field(default_factory=dict)

    def to_dict(self) -> dict[str, Any]:
        return {
            "id": self.id,
            "title": self.title,
            "description": self.description,
            "severity": self.severity,
            "confidence": self.confidence,
            "family": self.family,
            "module": self.module,
            "rva": self.rva,
            "rva_hex": f"0x{self.rva:X}" if self.rva is not None else None,
            "file_offset": self.file_offset,
            "file_offset_hex": (
                f"0x{self.file_offset:X}" if self.file_offset is not None else None
            ),
            "section": self.section,
            "evidence": self.evidence,
            "details": _json_safe(self.details),
        }

    @classmethod
    def from_dict(cls, payload: dict[str, Any]) -> "Finding":
        return cls(
            id=payload.get("id", ""),
            title=payload.get("title", ""),
            description=payload.get("description", ""),
            severity=payload.get("severity", INFO),
            confidence=payload.get("confidence", MEDIUM),
            family=payload.get("family", "general"),
            module=payload.get("module", "unknown"),
            rva=payload.get("rva"),
            file_offset=payload.get("file_offset"),
            section=payload.get("section"),
            evidence=payload.get("evidence", ""),
            details=payload.get("details") or {},
        )


@dataclass
class HotkeyInfo:
    """One recovered ``RegisterHotKey`` combination.

    The record is deliberately self-contained so it survives JSON and cache
    round-trips without the decoded CFG or the file mapping.
    """

    combination: str = "?"
    confidence: str = "LOW"
    call_rva: Optional[int] = None
    hotkey_name: Optional[str] = None
    modifiers: Optional[int] = None
    virtual_key: Optional[int] = None
    hotkey_id: Optional[int] = None
    api: str = "RegisterHotKey"
    api_source: str = "unknown"
    api_resolution: dict[str, Any] = field(default_factory=dict)
    arguments_complete: bool = False
    arguments_recovered: int = 0
    arguments_total: int = 4
    modifiers_known: bool = False
    virtual_key_known: bool = False
    hotkey_id_known: bool = False
    hwnd_known: bool = False
    wm_hotkey_linked: bool = False
    wm_hotkey_rva: Optional[int] = None
    message_loop: bool = False
    handler_thread_create: bool = False
    handler_address: Optional[int] = None
    argument_sources: dict[str, Any] = field(default_factory=dict)
    notes: list[str] = field(default_factory=list)

    def to_dict(self) -> dict[str, Any]:
        return {
            "combination": self.combination,
            "confidence": self.confidence,
            "call_rva": self.call_rva,
            "call_rva_hex": (
                f"0x{self.call_rva:X}" if self.call_rva is not None else None
            ),
            "hotkey_name": self.hotkey_name,
            "modifiers": self.modifiers,
            "modifiers_hex": (
                f"0x{self.modifiers:X}" if self.modifiers is not None else None
            ),
            "virtual_key": self.virtual_key,
            "virtual_key_hex": (
                f"0x{self.virtual_key:X}" if self.virtual_key is not None else None
            ),
            "hotkey_id": self.hotkey_id,
            "api": self.api,
            "api_source": self.api_source,
            "api_resolution": _json_safe(self.api_resolution),
            "arguments_complete": self.arguments_complete,
            "arguments_recovered": self.arguments_recovered,
            "arguments_total": self.arguments_total,
            "modifiers_known": self.modifiers_known,
            "virtual_key_known": self.virtual_key_known,
            "hotkey_id_known": self.hotkey_id_known,
            "hwnd_known": self.hwnd_known,
            "wm_hotkey_linked": self.wm_hotkey_linked,
            "wm_hotkey_rva": self.wm_hotkey_rva,
            "wm_hotkey_rva_hex": (
                f"0x{self.wm_hotkey_rva:X}"
                if self.wm_hotkey_rva is not None
                else None
            ),
            "message_loop": self.message_loop,
            "handler_thread_create": self.handler_thread_create,
            "handler_address": self.handler_address,
            "handler_address_hex": (
                f"0x{self.handler_address:X}"
                if self.handler_address is not None
                else None
            ),
            "argument_sources": _json_safe(self.argument_sources),
            "notes": list(self.notes),
        }

    @classmethod
    def from_dict(cls, payload: dict[str, Any]) -> "HotkeyInfo":
        return cls(
            combination=payload.get("combination", "?"),
            confidence=payload.get("confidence", "LOW"),
            call_rva=payload.get("call_rva"),
            hotkey_name=payload.get("hotkey_name"),
            modifiers=payload.get("modifiers"),
            virtual_key=payload.get("virtual_key"),
            hotkey_id=payload.get("hotkey_id"),
            api=payload.get("api", "RegisterHotKey"),
            api_source=payload.get("api_source", "unknown"),
            api_resolution=dict(payload.get("api_resolution") or {}),
            arguments_complete=payload.get("arguments_complete", False),
            arguments_recovered=payload.get("arguments_recovered", 0),
            arguments_total=payload.get("arguments_total", 4),
            modifiers_known=payload.get("modifiers_known", False),
            virtual_key_known=payload.get("virtual_key_known", False),
            hotkey_id_known=payload.get("hotkey_id_known", False),
            hwnd_known=payload.get("hwnd_known", False),
            wm_hotkey_linked=payload.get("wm_hotkey_linked", False),
            wm_hotkey_rva=payload.get("wm_hotkey_rva"),
            message_loop=payload.get("message_loop", False),
            handler_thread_create=payload.get("handler_thread_create", False),
            handler_address=payload.get("handler_address"),
            argument_sources=dict(payload.get("argument_sources") or {}),
            notes=list(payload.get("notes", [])),
        )


def _json_safe(value: Any) -> Any:
    if isinstance(value, bytes):
        return value.hex()
    if isinstance(value, dict):
        return {str(k): _json_safe(v) for k, v in value.items()}
    if isinstance(value, (list, tuple, set)):
        return [_json_safe(v) for v in value]
    return value


@dataclass
class ModuleStatus:
    name: str
    status: str  # ok | skipped | unavailable | error | partial
    message: str = ""
    duration_ms: float = 0.0

    def to_dict(self) -> dict[str, Any]:
        return {
            "name": self.name,
            "status": self.status,
            "message": self.message,
            "duration_ms": round(self.duration_ms, 2),
        }

    @classmethod
    def from_dict(cls, payload: dict[str, Any]) -> "ModuleStatus":
        return cls(
            name=payload.get("name", ""),
            status=payload.get("status", "ok"),
            message=payload.get("message", ""),
            duration_ms=payload.get("duration_ms", 0.0),
        )


@dataclass
class AnalysisContext:
    pe: PEInfo
    config: Any
    section_analysis: Any = None
    entrypoint_analysis: Any = None
    import_analysis: Any = None
    loader_analysis: Any = None
    hotkey_analysis: Any = None
    cfg_analysis: Any = None
    api_analysis: Any = None
    signature_analysis: Any = None
    findings: list[Finding] = field(default_factory=list)
    module_status: dict[str, ModuleStatus] = field(default_factory=dict)
    errors: list[str] = field(default_factory=list)
    warnings: list[str] = field(default_factory=list)
    analysis_incomplete: bool = False

    def add_finding(self, finding: Finding) -> None:
        self.findings.append(finding)

    def set_status(
        self, name: str, status: str, message: str = "", duration_ms: float = 0.0
    ) -> None:
        self.module_status[name] = ModuleStatus(
            name=name, status=status, message=message, duration_ms=duration_ms
        )


@dataclass
class VerdictResult:
    verdict: str
    score: float
    threshold_match: float
    threshold_suspicious: float
    explanation: str
    matched_families: list[str] = field(default_factory=list)
    score_breakdown: dict[str, float] = field(default_factory=dict)
    reasons: list[str] = field(default_factory=list)

    def to_dict(self) -> dict[str, Any]:
        return {
            "verdict": self.verdict,
            "score": round(self.score, 2),
            "threshold_match": self.threshold_match,
            "threshold_suspicious": self.threshold_suspicious,
            "explanation": self.explanation,
            "matched_families": self.matched_families,
            "score_breakdown": {
                k: round(v, 2) for k, v in self.score_breakdown.items()
            },
            "reasons": self.reasons,
        }

    @classmethod
    def from_dict(cls, payload: dict[str, Any]) -> "VerdictResult":
        return cls(
            verdict=payload.get("verdict", "UNKNOWN"),
            score=payload.get("score", 0.0),
            threshold_match=payload.get("threshold_match", 0.0),
            threshold_suspicious=payload.get("threshold_suspicious", 0.0),
            explanation=payload.get("explanation", ""),
            matched_families=list(payload.get("matched_families", [])),
            score_breakdown=dict(payload.get("score_breakdown") or {}),
            reasons=list(payload.get("reasons", [])),
        )


@dataclass
class AnalysisResult:
    pe: PEInfo
    context: AnalysisContext
    verdict: VerdictResult
    findings: list[Finding] = field(default_factory=list)
    hotkeys: list[HotkeyInfo] = field(default_factory=list)

    def _hotkey_items(self) -> list[HotkeyInfo]:
        if self.hotkeys:
            return self.hotkeys
        hotkey_analysis = getattr(self.context, "hotkey_analysis", None)
        return list(getattr(hotkey_analysis, "hotkeys", []) or [])

    def to_dict(self) -> dict[str, Any]:
        return {
            "file": self.pe.path,
            "size": self.pe.size,
            "sha256": self.pe.sha256,
            "md5": self.pe.md5,
            "pe": pe_to_dict(self.pe),
            "findings": [f.to_dict() for f in self.findings],
            "hotkeys": [item.to_dict() for item in self._hotkey_items()],
            "api_analysis": (
                self.context.api_analysis.to_dict()
                if getattr(self.context, "api_analysis", None) is not None
                and hasattr(self.context.api_analysis, "to_dict")
                else None
            ),
            "verdict": self.verdict.to_dict(),
            "modules": {
                name: status.to_dict()
                for name, status in self.context.module_status.items()
            },
            "errors": self.context.errors,
            "warnings": self.context.warnings,
            "analysis_incomplete": self.context.analysis_incomplete,
        }

    def compact(self) -> None:
        """Drop large binary data that reports never need.

        Section metadata, findings and verdicts are kept, so console and JSON
        output are unchanged.  This is what keeps memory flat when scanning a
        folder with many large executables.
        """
        for section in self.pe.sections:
            section.data = b""
        self.pe.header_bytes = b""
        cfg_analysis = self.context.cfg_analysis
        if cfg_analysis is not None:
            # The decoded CFG is only needed while the detection modules run.
            cfg_analysis.cfg = None
        self.pe.close_buffer()

    @classmethod
    def from_dict(cls, payload: dict[str, Any]) -> "AnalysisResult":
        pe = PEInfo.from_dict(payload.get("pe") or {})
        pe.path = payload.get("file", "")
        pe.size = payload.get("size", 0)
        pe.sha256 = payload.get("sha256", "")
        pe.md5 = payload.get("md5", "")
        context = AnalysisContext(pe=pe, config=None)
        context.module_status = {
            name: ModuleStatus.from_dict(item)
            for name, item in (payload.get("modules") or {}).items()
            if isinstance(item, dict)
        }
        context.errors = list(payload.get("errors", []))
        context.warnings = list(payload.get("warnings", []))
        context.analysis_incomplete = payload.get("analysis_incomplete", False)
        api_payload = payload.get("api_analysis")
        if isinstance(api_payload, dict):
            try:
                from analyzer.api_analyzer import ApiAnalysis

                context.api_analysis = ApiAnalysis.from_dict(api_payload)
            except Exception:
                context.api_analysis = None
        return cls(
            pe=pe,
            context=context,
            verdict=VerdictResult.from_dict(payload.get("verdict") or {}),
            findings=[
                Finding.from_dict(item)
                for item in payload.get("findings", [])
                if isinstance(item, dict)
            ],
            hotkeys=[
                HotkeyInfo.from_dict(item)
                for item in payload.get("hotkeys", [])
                if isinstance(item, dict)
            ],
        )


def pe_to_dict(pe: PEInfo) -> dict[str, Any]:
    return {
        "is_pe": pe.is_pe,
        "arch": pe.arch,
        "is_64": pe.is_64,
        "machine": pe.machine,
        "machine_hex": f"0x{pe.machine:X}",
        "image_base": pe.image_base,
        "image_base_hex": f"0x{pe.image_base:X}",
        "entry_point": pe.entry_point,
        "entry_point_hex": f"0x{pe.entry_point:X}",
        "size_of_image": pe.size_of_image,
        "size_of_image_hex": f"0x{pe.size_of_image:X}",
        "size_of_headers": pe.size_of_headers,
        "size_of_headers_hex": f"0x{pe.size_of_headers:X}",
        "number_of_sections": pe.number_of_sections,
        "timestamp": pe.timestamp,
        "file_characteristics": pe.file_characteristics,
        "file_characteristics_hex": f"0x{pe.file_characteristics:X}",
        "dll_characteristics": pe.dll_characteristics,
        "dll_characteristics_hex": f"0x{pe.dll_characteristics:X}",
        "subsystem": pe.subsystem,
        "checksum": pe.checksum,
        "sections": [
            {
                "index": s.index,
                "name": s.name,
                "virtual_address": s.virtual_address,
                "virtual_address_hex": f"0x{s.virtual_address:X}",
                "virtual_size": s.virtual_size,
                "virtual_size_hex": f"0x{s.virtual_size:X}",
                "pointer_to_raw_data": s.pointer_to_raw_data,
                "pointer_to_raw_data_hex": f"0x{s.pointer_to_raw_data:X}",
                "size_of_raw_data": s.size_of_raw_data,
                "size_of_raw_data_hex": f"0x{s.size_of_raw_data:X}",
                "characteristics": s.characteristics,
                "characteristics_hex": f"0x{s.characteristics:X}",
                "flags": s.flags_text(),
                "executable": s.is_executable,
                "writable": s.is_writable,
                "readable": s.is_readable,
                "entropy": round(s.entropy, 4),
                "data_truncated": s.data_truncated,
                "warnings": s.warnings,
            }
            for s in pe.sections
        ],
        "imports": pe.imports,
        "import_entries": [
            {
                "dll": e.dll,
                "name": e.name,
                "ordinal": e.ordinal,
                "iat_rva": e.iat_rva,
                "iat_rva_hex": f"0x{e.iat_rva:X}" if e.iat_rva is not None else None,
            }
            for e in pe.import_entries
        ],
        "exports": [
            {
                "name": e.name,
                "ordinal": e.ordinal,
                "address_rva": e.address_rva,
                "address_rva_hex": (
                    f"0x{e.address_rva:X}" if e.address_rva is not None else None
                ),
                "forwarder": e.forwarder,
            }
            for e in pe.exports
        ],
        "tls": {
            "present": pe.tls.present,
            "directory_rva": pe.tls.directory_rva,
            "callbacks_va": pe.tls.callbacks_va,
            "callback_rvas": pe.tls.callback_rvas,
            "warnings": pe.tls.warnings,
        },
        "certificate_offset": pe.certificate_offset,
        "certificate_size": pe.certificate_size,
        "overlay_offset": pe.overlay_offset,
        "overlay_size": pe.overlay_size,
        "overlay_entropy": round(pe.overlay_entropy, 4),
        "has_clr": pe.has_clr,
        "clr_rva": pe.clr_rva,
        "has_resources": pe.has_resources,
        "has_debug": pe.has_debug,
        "has_relocations": pe.has_relocations,
        "has_load_config": pe.has_load_config,
        "parse_errors": pe.parse_errors,
        "warnings": pe.warnings,
        "pefile_available": pe.pefile_available,
        "lief_available": pe.lief_available,
        "lief_notes": pe.lief_notes,
    }
