"""Defensive PE32 / PE32+ reader.

The parser uses a small hand-written header reader for the fields that matter
for structural analysis, then enriches the result with pefile when it is
available.  Header values are never trusted blindly: raw ranges, RVA ranges,
the section table and the entry point are all bounds-checked and problems are
reported as warnings instead of crashing the analysis.
"""

from __future__ import annotations

import hashlib
import mmap
import os
import struct
from pathlib import Path
from typing import Any, Optional

from .entropy_analyzer import shannon_entropy
from .models import (
    ExportEntry,
    ImportEntry,
    PEInfo,
    SectionInfo,
    TLSInfo,
)

try:  # pefile is the primary PE library, but a header-only mode is supported.
    import pefile  # type: ignore

    PEFILE_AVAILABLE = True
except Exception:  # pragma: no cover - depends on environment
    pefile = None  # type: ignore
    PEFILE_AVAILABLE = False


DIRECTORY_NAMES = {
    0: "EXPORT",
    1: "IMPORT",
    2: "RESOURCE",
    3: "EXCEPTION",
    4: "SECURITY",
    5: "BASERELOC",
    6: "DEBUG",
    7: "ARCHITECTURE",
    8: "GLOBALPTR",
    9: "TLS",
    10: "LOAD_CONFIG",
    11: "BOUND_IMPORT",
    12: "IAT",
    13: "DELAY_IMPORT",
    14: "COM_DESCRIPTOR",
    15: "RESERVED",
}

MACHINE_NAMES = {
    0x014C: "x86",
    0x8664: "x64",
    0x01C0: "ARM",
    0x01C4: "ARMv7",
    0xAA64: "ARM64",
    0x0200: "IA64",
    0x0EBC: "EFI",
}

# Data-directory indexes used repeatedly.
DIR_SECURITY = 4
DIR_TLS = 9
DIR_LOAD_CONFIG = 10
DIR_CLR = 14


def _u16(data: bytes, offset: int) -> Optional[int]:
    if offset < 0 or offset + 2 > len(data):
        return None
    return struct.unpack_from("<H", data, offset)[0]


def _u32(data: bytes, offset: int) -> Optional[int]:
    if offset < 0 or offset + 4 > len(data):
        return None
    return struct.unpack_from("<I", data, offset)[0]


def _u64(data: bytes, offset: int) -> Optional[int]:
    if offset < 0 or offset + 8 > len(data):
        return None
    return struct.unpack_from("<Q", data, offset)[0]


def _decode_name(raw: bytes) -> str:
    name = raw.split(b"\x00", 1)[0]
    text = name.decode("latin-1", errors="replace")
    if not text:
        return "<unnamed>"
    # Keep the report readable even for non-printable / adversarial names.
    if any(ord(ch) < 0x20 or ord(ch) == 0x7F for ch in text):
        return "".join(
            ch if 0x20 <= ord(ch) < 0x7F else f"\\x{ord(ch):02x}" for ch in text
        )
    return text


def _align_up(value: int, alignment: int) -> int:
    if alignment <= 0:
        return value
    return (value + alignment - 1) // alignment * alignment


def _read_sections(
    data: bytes, table_offset: int, count: int, warnings: list[str]
) -> list[SectionInfo]:
    sections: list[SectionInfo] = []
    # One view of the whole mapping; section slices below are zero-copy.
    file_view = memoryview(data)
    max_count = min(count, 96)
    if count > 96:
        warnings.append(
            f"NumberOfSections={count} is unusually large; only the first 96 were parsed"
        )
    for index in range(max_count):
        offset = table_offset + index * 40
        if offset + 40 > len(data):
            warnings.append(
                f"Section table entry {index} at file offset 0x{offset:X} is outside the file"
            )
            break
        raw_name = data[offset : offset + 8]
        virtual_size = _u32(data, offset + 8) or 0
        virtual_address = _u32(data, offset + 12) or 0
        size_of_raw_data = _u32(data, offset + 16) or 0
        pointer_to_raw_data = _u32(data, offset + 20) or 0
        characteristics = _u32(data, offset + 36) or 0

        section_warnings: list[str] = []
        raw_view = file_view[0:0]
        truncated = False
        if size_of_raw_data:
            if pointer_to_raw_data >= len(data):
                section_warnings.append(
                    "PointerToRawData is outside the file; raw data is unavailable"
                )
                truncated = True
            else:
                end = pointer_to_raw_data + size_of_raw_data
                if end > len(data):
                    section_warnings.append(
                        "SizeOfRawData extends past EOF; raw data was clamped"
                    )
                    truncated = True
                    end = len(data)
                raw_view = file_view[pointer_to_raw_data:end]

        if virtual_size == 0:
            section_warnings.append("VirtualSize is zero")
        if size_of_raw_data == 0 and virtual_size:
            # .bss-like section; not an error.
            pass

        sections.append(
            SectionInfo(
                index=index,
                name=_decode_name(raw_name),
                raw_name=raw_name,
                virtual_address=virtual_address,
                virtual_size=virtual_size,
                pointer_to_raw_data=pointer_to_raw_data,
                size_of_raw_data=size_of_raw_data,
                characteristics=characteristics,
                entropy=shannon_entropy(raw_view),
                data=raw_view,
                data_truncated=truncated,
                warnings=section_warnings,
            )
        )
    return sections


def _read_data_directories(
    data: bytes,
    optional_offset: int,
    is_64: bool,
    size_of_optional_header: int,
    size_of_image: int,
    warnings: list[str],
) -> list[dict[str, Any]]:
    if is_64:
        number_offset = optional_offset + 108
        directories_offset = optional_offset + 112
    else:
        number_offset = optional_offset + 92
        directories_offset = optional_offset + 96

    number = _u32(data, number_offset)
    if number is None:
        warnings.append("NumberOfRvaAndSizes is outside the file")
        return []
    if number > 16:
        warnings.append(
            f"NumberOfRvaAndSizes={number} is larger than the PE limit of 16; using 16"
        )
        number = 16
    available = max(0, (optional_offset + size_of_optional_header - directories_offset) // 8)
    if number > available:
        warnings.append(
            "Data directory array extends past SizeOfOptionalHeader; entries were clamped"
        )
        number = available

    directories: list[dict[str, Any]] = []
    for index in range(number):
        offset = directories_offset + index * 8
        va = _u32(data, offset)
        size = _u32(data, offset + 4)
        if va is None or size is None:
            warnings.append(f"Data directory {index} is outside the file")
            break
        entry = {
            "index": index,
            "name": DIRECTORY_NAMES.get(index, f"DIR{index}"),
            "virtual_address": va,
            "size": size,
            "is_file_offset": index == DIR_SECURITY,
        }
        if va or size:
            if index != DIR_SECURITY:
                if size_of_image and va + size > size_of_image:
                    warnings.append(
                        f"Data directory {entry['name']} (0x{va:X}+0x{size:X}) "
                        f"extends beyond SizeOfImage 0x{size_of_image:X}"
                    )
            elif va + size > len(data):
                warnings.append(
                    f"Certificate table (file offset 0x{va:X}+0x{size:X}) "
                    "extends beyond EOF"
                )
        directories.append(entry)
    return directories


def _compute_overlay(pe: PEInfo, data: bytes) -> None:
    raw_ends = [
        section.raw_end
        for section in pe.sections
        if section.size_of_raw_data and section.pointer_to_raw_data < len(data)
    ]
    if not raw_ends:
        pe.overlay_offset = None
        pe.overlay_size = 0
        pe.overlay_entropy = 0.0
        return
    end = min(max(raw_ends), len(data))
    if end < len(data):
        pe.overlay_offset = end
        pe.overlay_size = len(data) - end
        pe.overlay_entropy = shannon_entropy(data[end:])
        if (
            pe.certificate_offset is not None
            and pe.certificate_size
            and pe.certificate_offset >= end
            and pe.certificate_offset + pe.certificate_size <= len(data)
        ):
            pe.warnings.append(
                "Overlay contains the certificate table; overlay size includes it"
            )
    else:
        pe.overlay_offset = None
        pe.overlay_size = 0
        pe.overlay_entropy = 0.0


def _validate(pe: PEInfo, data: bytes) -> None:
    size = len(data)
    if pe.size_of_headers > size:
        pe.warnings.append("SizeOfHeaders is larger than the file")
    if pe.size_of_headers and pe.number_of_sections:
        # The section table must normally live inside the header area.  A table
        # that spills past SizeOfHeaders is a structural anomaly (some packers
        # do this deliberately), so report it instead of trusting it.
        table_start = _find_section_table_offset(data, pe)
        if table_start is not None:
            table_end = table_start + pe.number_of_sections * 40
            if table_end > pe.size_of_headers:
                pe.warnings.append(
                    "Section table extends beyond SizeOfHeaders "
                    f"(table end 0x{table_end:X}, headers 0x{pe.size_of_headers:X})"
                )

    if pe.entry_point:
        if pe.size_of_image and pe.entry_point >= pe.size_of_image:
            pe.warnings.append(
                f"AddressOfEntryPoint 0x{pe.entry_point:X} is outside SizeOfImage"
            )
        if pe.section_by_rva(pe.entry_point) is None:
            pe.warnings.append(
                f"AddressOfEntryPoint 0x{pe.entry_point:X} is not inside any section"
            )

    for section in pe.sections:
        for message in section.warnings:
            pe.warnings.append(f"Section {section.name}: {message}")
        if section.size_of_raw_data and section.pointer_to_raw_data < pe.size_of_headers:
            pe.warnings.append(
                f"Section {section.name} raw data starts inside the headers"
            )
        if section.virtual_address >= pe.size_of_image and pe.size_of_image:
            pe.warnings.append(
                f"Section {section.name} VirtualAddress is outside SizeOfImage"
            )

    # RVA and raw-range overlaps.  These are not automatically malicious, but
    # they make the rest of the analysis less trustworthy.
    for i, first in enumerate(pe.sections):
        for second in pe.sections[i + 1 :]:
            if first.rva_start < second.rva_end and second.rva_start < first.rva_end:
                pe.warnings.append(
                    f"Sections {first.name} and {second.name} overlap in RVA space"
                )
            if (
                first.size_of_raw_data
                and second.size_of_raw_data
                and first.raw_start < second.raw_end
                and second.raw_start < first.raw_end
            ):
                pe.warnings.append(
                    f"Sections {first.name} and {second.name} overlap in file space"
                )


def _find_section_table_offset(data: bytes, pe: PEInfo) -> Optional[int]:
    """Locate the section table using the DOS/PE headers again."""
    e_lfanew = _u32(data, 0x3C)
    if e_lfanew is None or e_lfanew + 24 > len(data):
        return None
    optional_size = _u16(data, e_lfanew + 20)
    if optional_size is None:
        return None
    offset = e_lfanew + 24 + optional_size
    if offset > len(data):
        return None
    return offset


def _parse_manual(
    data: bytes,
    path: str,
    *,
    known_sha256: Optional[str] = None,
    known_md5: Optional[str] = None,
) -> PEInfo:
    pe = PEInfo(
        path=path,
        size=len(data),
        sha256=known_sha256 or hashlib.sha256(data).hexdigest(),
        md5=known_md5 or hashlib.md5(data).hexdigest(),
        pefile_available=PEFILE_AVAILABLE,
    )
    pe.header_bytes = data[: min(0x2000, len(data))]

    if len(data) < 0x40:
        pe.parse_errors.append("File is too small to contain a DOS header")
        return pe
    if data[:2] != b"MZ":
        pe.parse_errors.append("Missing MZ signature")
        return pe
    e_lfanew = _u32(data, 0x3C)
    if e_lfanew is None or e_lfanew < 0x40 or e_lfanew + 24 > len(data):
        pe.parse_errors.append("Invalid e_lfanew / PE header offset")
        return pe
    if data[e_lfanew : e_lfanew + 4] != b"PE\x00\x00":
        pe.parse_errors.append("Missing PE signature")
        return pe

    pe.is_pe = True
    machine = _u16(data, e_lfanew + 4) or 0
    number_of_sections = _u16(data, e_lfanew + 6) or 0
    timestamp = _u32(data, e_lfanew + 8) or 0
    optional_size = _u16(data, e_lfanew + 20) or 0
    file_characteristics = _u16(data, e_lfanew + 22) or 0

    pe.machine = machine
    pe.arch = MACHINE_NAMES.get(machine, f"0x{machine:X}")
    pe.number_of_sections = number_of_sections
    pe.timestamp = timestamp
    pe.file_characteristics = file_characteristics

    optional_offset = e_lfanew + 24
    if optional_offset + 2 > len(data):
        pe.parse_errors.append("Optional header is outside the file")
        return pe
    magic = _u16(data, optional_offset) or 0
    pe.optional_header_magic = magic
    pe.is_64 = magic == 0x20B
    if magic not in (0x10B, 0x20B):
        pe.parse_errors.append(f"Unsupported optional header magic 0x{magic:X}")
        return pe

    if pe.is_64:
        pe.image_base = _u64(data, optional_offset + 24) or 0
    else:
        pe.image_base = _u32(data, optional_offset + 28) or 0
    pe.entry_point = _u32(data, optional_offset + 16) or 0
    pe.section_alignment = _u32(data, optional_offset + 32) or 0
    pe.file_alignment = _u32(data, optional_offset + 36) or 0
    pe.size_of_image = _u32(data, optional_offset + 56) or 0
    pe.size_of_headers = _u32(data, optional_offset + 60) or 0
    pe.checksum = _u32(data, optional_offset + 64) or 0
    pe.subsystem = _u16(data, optional_offset + 68) or 0
    pe.dll_characteristics = _u16(data, optional_offset + 70) or 0

    if optional_size == 0:
        optional_size = 0xF0 if pe.is_64 else 0xE0
        pe.warnings.append(
            "SizeOfOptionalHeader is zero; using the standard size for the magic"
        )
    if optional_offset + optional_size > len(data):
        pe.warnings.append("Optional header extends past EOF; section table may be invalid")
        optional_size = max(0, len(data) - optional_offset)

    pe.data_directories = _read_data_directories(
        data,
        optional_offset,
        pe.is_64,
        optional_size,
        pe.size_of_image,
        pe.warnings,
    )

    section_table_offset = optional_offset + optional_size
    pe.sections = _read_sections(
        data, section_table_offset, number_of_sections, pe.warnings
    )
    if number_of_sections and len(pe.sections) != number_of_sections:
        pe.warnings.append(
            f"Parsed {len(pe.sections)} of {number_of_sections} section headers"
        )

    if pe.file_alignment and (pe.file_alignment & (pe.file_alignment - 1)):
        pe.warnings.append("FileAlignment is not a power of two")
    if pe.section_alignment and (pe.section_alignment & (pe.section_alignment - 1)):
        pe.warnings.append("SectionAlignment is not a power of two")

    return pe


def _enrich_with_pefile(pe: PEInfo, data: bytes) -> None:
    if not PEFILE_AVAILABLE or pefile is None:
        pe.warnings.append(
            "pefile is not installed; imports, exports, TLS and directories are limited"
        )
        return
    try:
        # fast_load avoids parsing the exception and relocation directories,
        # which can take tens of seconds on large Electron/game executables.
        # We only need imports, exports and TLS; directory *presence* is read
        # from the headers by our own parser.
        parsed = pefile.PE(data=data, fast_load=True)
        wanted = [
            pefile.DIRECTORY_ENTRY["IMAGE_DIRECTORY_ENTRY_IMPORT"],
            pefile.DIRECTORY_ENTRY["IMAGE_DIRECTORY_ENTRY_EXPORT"],
            pefile.DIRECTORY_ENTRY["IMAGE_DIRECTORY_ENTRY_TLS"],
        ]
        try:
            parsed.parse_data_directories(directories=wanted)
        except Exception:
            # A malformed directory must not abort the rest of the analysis.
            pass
    except Exception as exc:  # pefile raises PEFormatError for many malformed files
        pe.parse_errors.append(f"pefile could not parse the file: {exc}")
        return

    try:
        # Imports
        if hasattr(parsed, "DIRECTORY_ENTRY_IMPORT"):
            for entry in parsed.DIRECTORY_ENTRY_IMPORT:
                dll = entry.dll.decode("latin-1", errors="replace") if entry.dll else "<unknown>"
                names: list[str] = []
                for imp in entry.imports:
                    name = imp.name.decode("latin-1", errors="replace") if imp.name else None
                    ordinal = imp.ordinal if not name else None
                    names.append(name if name is not None else f"#{ordinal}")
                    pe.import_entries.append(
                        ImportEntry(
                            dll=dll,
                            name=name,
                            ordinal=ordinal,
                            iat_rva=imp.address,
                            hint=getattr(imp, "hint", None),
                        )
                    )
                pe.imports[dll] = names

        # Exports
        if hasattr(parsed, "DIRECTORY_ENTRY_EXPORT"):
            export = parsed.DIRECTORY_ENTRY_EXPORT
            if export and getattr(export, "symbols", None):
                for symbol in export.symbols:
                    name = symbol.name.decode("latin-1", errors="replace") if symbol.name else None
                    forwarder = (
                        symbol.forwarder.decode("latin-1", errors="replace")
                        if symbol.forwarder
                        else None
                    )
                    pe.exports.append(
                        ExportEntry(
                            name=name,
                            ordinal=symbol.ordinal,
                            address_rva=symbol.address,
                            forwarder=forwarder,
                        )
                    )

        # TLS
        if hasattr(parsed, "DIRECTORY_ENTRY_TLS"):
            tls_dir = parsed.DIRECTORY_ENTRY_TLS
            tls = TLSInfo(present=True)
            struct = getattr(tls_dir, "struct", None)
            if struct is not None:
                tls.callbacks_va = struct.AddressOfCallBacks
            directory = pe.data_directory(DIR_TLS)
            if directory:
                tls.directory_rva = directory["virtual_address"]
                tls.directory_offset = pe.rva_to_offset(directory["virtual_address"])
            pe.tls = tls

        # Certificate table
        security = pe.data_directory(DIR_SECURITY)
        if security and security["virtual_address"]:
            pe.certificate_offset = security["virtual_address"]
            pe.certificate_size = security["size"]

        # CLR / .NET
        clr = pe.data_directory(DIR_CLR)
        if clr and clr["virtual_address"] and clr["size"]:
            pe.has_clr = True
            pe.clr_rva = clr["virtual_address"]

        pe.has_resources = bool(
            (pe.data_directory(2) or {}).get("virtual_address")
            or (pe.data_directory(2) or {}).get("size")
        )
        pe.has_debug = bool(
            (pe.data_directory(6) or {}).get("virtual_address")
            or (pe.data_directory(6) or {}).get("size")
        )
        pe.has_relocations = bool(
            (pe.data_directory(5) or {}).get("virtual_address")
            or (pe.data_directory(5) or {}).get("size")
        )
        pe.has_load_config = bool(
            (pe.data_directory(DIR_LOAD_CONFIG) or {}).get("virtual_address")
            or (pe.data_directory(DIR_LOAD_CONFIG) or {}).get("size")
        )
    finally:
        try:
            parsed.close()
        except Exception:
            pass


def _read_tls_callbacks_from_data(
    pe: PEInfo, data: bytes, callbacks_va: Optional[int]
) -> list[int]:
    if not callbacks_va or not pe.image_base:
        return []
    rva = callbacks_va - pe.image_base
    if rva < 0:
        return []
    offset = pe.rva_to_offset(rva)
    if offset is None:
        return []
    pointer_size = 8 if pe.is_64 else 4
    callbacks: list[int] = []
    for index in range(64):
        current = offset + index * pointer_size
        if current + pointer_size > len(data):
            break
        value = (
            struct.unpack_from("<Q", data, current)[0]
            if pointer_size == 8
            else struct.unpack_from("<I", data, current)[0]
        )
        if value == 0:
            break
        callback_rva = value - pe.image_base
        if callback_rva < 0:
            break
        callbacks.append(callback_rva)
    return callbacks


def _lief_crosscheck(pe: PEInfo, path: str) -> None:
    try:
        import lief  # type: ignore
    except Exception:
        pe.lief_available = False
        return
    try:
        binary = lief.parse(path)
        if binary is None:
            pe.lief_available = False
            return
        pe.lief_available = True
        lief_sections = len(getattr(binary, "sections", []))
        if lief_sections != len(pe.sections):
            pe.lief_notes.append(
                f"LIEF reports {lief_sections} sections, parser reports {len(pe.sections)}"
            )
        try:
            lief_ep = int(binary.optional_header.addressof_entrypoint)
            if lief_ep != pe.entry_point:
                pe.lief_notes.append(
                    f"LIEF entry point 0x{lief_ep:X} differs from parser 0x{pe.entry_point:X}"
                )
        except Exception:
            pass
        try:
            lief_base = int(binary.optional_header.imagebase)
            if lief_base != pe.image_base:
                pe.lief_notes.append(
                    f"LIEF image base 0x{lief_base:X} differs from parser 0x{pe.image_base:X}"
                )
        except Exception:
            pass
    except Exception as exc:
        pe.lief_available = False
        pe.lief_notes.append(f"LIEF analysis failed: {exc}")


def parse_pe(
    path: str | os.PathLike[str],
    *,
    use_lief: bool = False,
    known_sha256: Optional[str] = None,
    known_md5: Optional[str] = None,
) -> PEInfo:
    """Parse a PE file and return a PEInfo.

    The file is memory-mapped, so large executables are not copied into a
    Python ``bytes`` object and section views are zero-copy.  This function
    only reads the file; it never loads, maps as an image or executes it.
    Call ``PEInfo.close_buffer()`` (or ``AnalysisResult.compact()``) when the
    analysis is finished to release the mapping promptly.
    """
    path_str = os.fspath(path)
    buffer = None
    data: Any = b""
    try:
        with open(path_str, "rb") as handle:
            size = os.fstat(handle.fileno()).st_size
            if size > 0:
                try:
                    buffer = mmap.mmap(handle.fileno(), 0, access=mmap.ACCESS_READ)
                    data = buffer
                except (OSError, ValueError):
                    buffer = None
            if buffer is None:
                data = handle.read()
    except Exception as exc:
        return PEInfo(
            path=path_str,
            size=0,
            sha256="",
            md5="",
            is_pe=False,
            parse_errors=[f"Could not read file: {exc}"],
            pefile_available=PEFILE_AVAILABLE,
        )

    pe = _parse_manual(
        data, path_str, known_sha256=known_sha256, known_md5=known_md5
    )
    pe.file_buffer = buffer if buffer is not None else data
    if pe.is_pe:
        _enrich_with_pefile(pe, data)
        # pefile's parsed TLS callbacks are more reliable than a manual read
        # when the array is outside the header copy; read them from the full
        # buffer here.
        if pe.tls.present and pe.tls.callbacks_va:
            callbacks = _read_tls_callbacks_from_data(pe, data, pe.tls.callbacks_va)
            if callbacks:
                pe.tls.callback_rvas = callbacks
                pe.tls.raw_callbacks = [pe.image_base + rva for rva in callbacks]
        _compute_overlay(pe, data)
        _validate(pe, data)
        if use_lief:
            _lief_crosscheck(pe, path_str)
    else:
        # Still compute the overlay for non-PE files for reporting completeness.
        pe.overlay_offset = 0
        pe.overlay_size = len(data)
        pe.overlay_entropy = shannon_entropy(data)

    return pe
