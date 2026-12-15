"""Import table and API-usage analysis.

The import analyser answers two questions:

* Which API groups does the file import statically?
* Are API names present as strings inside the entry-point section while being
  absent from the import table?  The second question is the useful one for the
  modifier: it resolves ``RegisterHotKey``/``LoadLibraryA`` by walking the PEB
  export tables instead of importing them.
"""

from __future__ import annotations

import re
from dataclasses import dataclass, field
from typing import Optional

from .models import (
    INFO,
    LOW,
    MEDIUM,
    STRONG,
    WEAK,
    Finding,
    PEInfo,
)


# API groups are used only to describe the file.  None of them is sufficient
# on its own to reach a MATCH verdict.
API_GROUPS: dict[str, set[str]] = {
    "hotkey": {
        "RegisterHotKey",
        "UnregisterHotKey",
        "RegisterHotKeyExW",
        "GetAsyncKeyState",
        "GetKeyState",
        "SetWindowsHookExW",
        "SetWindowsHookExA",
        "GetKeyboardState",
        "MapVirtualKeyW",
    },
    "message_loop": {
        "GetMessageW",
        "GetMessageA",
        "PeekMessageW",
        "PeekMessageA",
        "DispatchMessageW",
        "TranslateMessage",
        "PostQuitMessage",
    },
    "thread": {
        "CreateThread",
        "CreateRemoteThread",
        "CreateRemoteThreadEx",
        "RtlCreateUserThread",
        "NtCreateThreadEx",
        "_beginthreadex",
        "ResumeThread",
        "SetThreadContext",
    },
    "memory_protect": {
        "VirtualProtect",
        "VirtualProtectEx",
        "VirtualAlloc",
        "VirtualAllocEx",
        "NtProtectVirtualMemory",
        "NtAllocateVirtualMemory",
    },
    "process_memory": {
        "ReadProcessMemory",
        "WriteProcessMemory",
        "NtReadVirtualMemory",
        "NtWriteVirtualMemory",
        "OpenProcess",
    },
    "loader": {
        "LoadLibraryA",
        "LoadLibraryW",
        "LoadLibraryExW",
        "GetProcAddress",
        "LdrLoadDll",
        "LdrGetProcedureAddress",
    },
    "anti_debug": {
        "IsDebuggerPresent",
        "CheckRemoteDebuggerPresent",
        "NtQueryInformationProcess",
        "OutputDebugStringW",
        "OutputDebugStringA",
    },
}


# Names that the modifier is known to resolve dynamically.  These are generic
# Windows API names, not sample-specific strings.
DYNAMIC_API_NAMES: tuple[str, ...] = (
    "CreateThread",
    "VirtualProtect",
    "ExitProcess",
    "WaitForSingleObject",
    "TerminateProcess",
    "LoadLibraryA",
    "CloseHandle",
    "GetMessageW",
    "RegisterHotKey",
    "UnregisterHotKey",
    "VirtualAlloc",
    "GetProcAddress",
    "LoadLibraryW",
)

# Shortest API name string we will accept when scanning a section.
_MIN_API_NAME_LEN = 6


@dataclass
class DynamicApi:
    name: str
    file_offset: int
    rva: int
    section: str

    def to_dict(self) -> dict:
        return {
            "name": self.name,
            "file_offset": self.file_offset,
            "file_offset_hex": f"0x{self.file_offset:X}",
            "rva": self.rva,
            "rva_hex": f"0x{self.rva:X}",
            "section": self.section,
        }


@dataclass
class ImportAnalysis:
    total_functions: int = 0
    dll_count: int = 0
    dlls: dict[str, int] = field(default_factory=dict)
    groups: dict[str, list[str]] = field(default_factory=dict)
    imported_names: set[str] = field(default_factory=set)
    dynamic_apis: list[DynamicApi] = field(default_factory=list)
    dynamic_api_names: list[str] = field(default_factory=list)
    tracked_dynamic_names: list[str] = field(default_factory=list)
    tracked_dynamic_calls: list[dict] = field(default_factory=list)
    api_tracking_available: bool = False
    ep_section: Optional[str] = None
    findings: list[Finding] = field(default_factory=list)

    def to_dict(self) -> dict:
        return {
            "total_functions": self.total_functions,
            "dll_count": self.dll_count,
            "dlls": self.dlls,
            "groups": {name: sorted(values) for name, values in self.groups.items()},
            "dynamic_apis": [api.to_dict() for api in self.dynamic_apis],
            "dynamic_api_names": self.dynamic_api_names,
            "tracked_dynamic_names": self.tracked_dynamic_names,
            "tracked_dynamic_calls": self.tracked_dynamic_calls,
            "api_tracking_available": self.api_tracking_available,
            "ep_section": self.ep_section,
        }


def _find_ascii_strings(data: bytes, min_length: int) -> list[tuple[int, str]]:
    results: list[tuple[int, str]] = []
    for match in re.finditer(rb"[\x20-\x7e]{%d,}" % min_length, data):
        try:
            text = match.group().decode("ascii")
        except UnicodeDecodeError:
            continue
        results.append((match.start(), text))
    return results


def analyze_imports(
    pe: PEInfo,
    *,
    scan_ep_section: bool = True,
    max_string_scan: int = 0x4000,
    api_analysis: Optional[object] = None,
) -> ImportAnalysis:
    analysis = ImportAnalysis()

    analysis.dlls = {dll: len(names) for dll, names in pe.imports.items()}
    analysis.dll_count = len(pe.imports)
    analysis.total_functions = sum(len(names) for names in pe.imports.values())
    analysis.imported_names = pe.import_names()

    for group, names in API_GROUPS.items():
        present = sorted(analysis.imported_names & names)
        if present:
            analysis.groups[group] = present

    ep_section = pe.entry_point_section
    if ep_section is not None:
        analysis.ep_section = ep_section.name

    # ---- dynamic API names in the entry-point section -----------------
    if scan_ep_section and ep_section is not None and ep_section.data:
        # The loader stub is at the start of the section; scanning a bounded
        # prefix keeps the cost low even for multi-megabyte sections.
        window = bytes(ep_section.data[: max_string_scan])
        seen: set[str] = set()
        for offset, text in _find_ascii_strings(window, _MIN_API_NAME_LEN):
            for name in DYNAMIC_API_NAMES:
                if text == name and name not in seen:
                    seen.add(name)
                    analysis.dynamic_apis.append(
                        DynamicApi(
                            name=name,
                            file_offset=ep_section.pointer_to_raw_data + offset,
                            rva=ep_section.virtual_address + offset,
                            section=ep_section.name,
                        )
                    )
        analysis.dynamic_api_names = sorted(seen)

    # The universal API tracker adds resolved dynamic calls to the inventory,
    # but the legacy string-scan fields above remain the scoring inputs.  This
    # avoids counting the same hotkey twice: hotkey_core owns the call and this
    # module only reports the resolution context.
    if api_analysis is not None:
        analysis.api_tracking_available = bool(
            getattr(api_analysis, "available", False)
        )
        dynamic_calls = list(getattr(api_analysis, "dynamic_calls", []) or [])
        analysis.tracked_dynamic_names = sorted(
            {
                getattr(call, "api_name", None)
                for call in dynamic_calls
                if getattr(call, "api_name", None)
            }
        )
        analysis.tracked_dynamic_calls = [
            call.to_dict() for call in dynamic_calls[:32]
        ]

    # ---- findings -----------------------------------------------------
    if analysis.groups:
        parts = []
        for group in sorted(analysis.groups):
            parts.append(f"{group}={','.join(analysis.groups[group])}")
        analysis.findings.append(
            Finding(
                id="IMP_API_GROUPS",
                title="Notable API groups are imported statically",
                description=(
                    "The import table contains APIs from groups that are common in "
                    "hotkey tools, memory tools and injectors.  These APIs are used by "
                    "many legitimate programs and are informational on their own."
                ),
                severity=INFO,
                confidence=MEDIUM,
                family="imports",
                module="imports",
                evidence="; ".join(parts),
                details={"groups": {k: v for k, v in analysis.groups.items()}},
            )
        )

    absent_dynamic = [
        api for api in analysis.dynamic_apis if api.name not in analysis.imported_names
    ]
    if absent_dynamic:
        names = sorted({api.name for api in absent_dynamic})
        analysis.findings.append(
            Finding(
                id="IMP_DYNAMIC_API_STRINGS",
                title="API names appear in the entry-point section but are not imported",
                description=(
                    "One or more Windows API names exist as strings in the entry-point "
                    "section while being absent from the import table.  This is the "
                    "signature of runtime API resolution (PEB/export walking).  The "
                    "strings themselves are generic API names, not sample-specific."
                ),
                severity=WEAK,
                confidence=MEDIUM,
                family="dynamic_resolution",
                module="imports",
                rva=absent_dynamic[0].rva,
                file_offset=absent_dynamic[0].file_offset,
                section=ep_section.name if ep_section else None,
                evidence="Dynamically resolved names: " + ", ".join(names),
                details={"apis": [api.to_dict() for api in absent_dynamic]},
            )
        )

    # ``RegisterHotKey`` in a non-imported EP section is a particularly strong
    # hint, but still only one evidence family.
    hotkey_dynamic = [
        api for api in absent_dynamic if api.name == "RegisterHotKey"
    ]
    if hotkey_dynamic:
        analysis.findings.append(
            Finding(
                id="IMP_DYNAMIC_HOTKEY",
                title="RegisterHotKey is resolved dynamically",
                description=(
                    "RegisterHotKey is present as a string in the entry-point section but "
                    "is not in the import table, which means the code resolves it at "
                    "runtime.  Legitimate applications normally import it directly."
                ),
                severity=STRONG,
                confidence=MEDIUM,
                family="dynamic_hotkey",
                module="imports",
                rva=hotkey_dynamic[0].rva,
                file_offset=hotkey_dynamic[0].file_offset,
                section=ep_section.name if ep_section else None,
                evidence=f"RegisterHotKey string at RVA 0x{hotkey_dynamic[0].rva:X}",
                details={"api": hotkey_dynamic[0].to_dict()},
            )
        )

    return analysis
