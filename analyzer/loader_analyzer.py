"""Loader analysis: PEB walking, export parsing and dynamic API resolution.

This module looks for the *loader core* of the modifier inside the
entry-point region:

* access to the Process Environment Block (``gs:[0x60]`` / ``fs:[0x30]``),
* the loader data list and its module walk,
* a case-insensitive module-name hash loop (``ror``/``add``),
* parsing of an export directory (``0x3c``/``0x88``/``0x18``/``0x20``/
  ``0x24``/``0x1c``),
* indirect calls to the resolved functions,
* the ``FF 25 00 00 00 00`` jump-stub write used to hook ExitProcess,
* a reference from the loader data to the hidden code island.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Optional

from .code_utils import (
    find_rel32_call_targets,
    find_string,
    read_pointer,
    resolve_stored_pointer,
    rip_target,
    snapshot_call_args,
)
from .control_flow_analyzer import ControlFlowAnalysis
from .disassembler import Disassembler, InstructionInfo
from .models import (
    HIGH,
    INFO,
    LOW,
    MEDIUM,
    STRONG,
    WEAK,
    Finding,
    PEInfo,
    SectionInfo,
)
from .section_analyzer import SectionAnalysis


# Export-directory field offsets in the PE image.  ``0x3c`` is e_lfanew;
# ``0x88`` is the export data directory in the optional header.
_EXPORT_SIGNATURE_OFFSETS = {0x3C, 0x88}
_EXPORT_FIELD_OFFSETS = {0x18, 0x1C, 0x20, 0x24}

_LOADER_API_NAMES = (
    "CreateThread",
    "VirtualProtect",
    "ExitProcess",
    "WaitForSingleObject",
    "TerminateProcess",
    "LoadLibraryA",
    "CloseHandle",
    "GetMessageW",
    "RegisterHotKey",
)

# Sensitive APIs whose runtime resolution (GetProcAddress / LdrGetProcedureAddress
# / manual export walk) is characteristic of a loader rather than of ordinary
# CRT delay-loading (CorExitProcess, DecodePointer, etc.).
_RUNTIME_LOADER_APIS = frozenset(
    {
        "RegisterHotKey",
        "UnregisterHotKey",
        "VirtualAlloc",
        "VirtualProtect",
        "CreateThread",
        "ExitProcess",
        "TerminateProcess",
        "WaitForSingleObject",
        "GetMessageW",
        "PeekMessageW",
        "LoadLibraryA",
        "LoadLibraryW",
        "GetModuleHandleA",
        "GetProcAddress",
    }
)


@dataclass
class LoaderAnalysis:
    available: bool = False
    peb_access: bool = False
    peb_instruction: Optional[str] = None
    ldr_access: bool = False
    module_list_walk: bool = False
    name_hash_loop: bool = False
    hash_instruction: Optional[str] = None
    export_parse: bool = False
    export_offsets_found: list[int] = field(default_factory=list)
    dynamic_calls: int = 0
    api_names: list[str] = field(default_factory=list)
    resolved_api_names: list[str] = field(default_factory=list)
    referenced_api_names: list[str] = field(default_factory=list)
    dynamic_api_names: list[str] = field(default_factory=list)
    runtime_loader_resolution: bool = False
    dynamic_loader_api_names: list[str] = field(default_factory=list)
    code_memory_operations: bool = False
    dynamic_code_memory: bool = False
    api_call_count: int = 0
    api_tracking_used: bool = False
    loads_user32: bool = False
    ff25_stub_write: bool = False
    exitprocess_hook: bool = False
    create_thread_handoff: bool = False
    hidden_island_ref: bool = False
    hidden_island_targets: list[int] = field(default_factory=list)
    loader_core: bool = False
    score: float = 0.0
    findings: list[Finding] = field(default_factory=list)
    notes: list[str] = field(default_factory=list)

    def to_dict(self) -> dict:
        return {
            "available": self.available,
            "peb_access": self.peb_access,
            "peb_instruction": self.peb_instruction,
            "ldr_access": self.ldr_access,
            "module_list_walk": self.module_list_walk,
            "name_hash_loop": self.name_hash_loop,
            "hash_instruction": self.hash_instruction,
            "export_parse": self.export_parse,
            "export_offsets_found": [f"0x{v:X}" for v in self.export_offsets_found],
            "dynamic_calls": self.dynamic_calls,
            "api_names": self.api_names,
            "resolved_api_names": self.resolved_api_names,
            "referenced_api_names": self.referenced_api_names,
            "dynamic_api_names": self.dynamic_api_names,
            "runtime_loader_resolution": self.runtime_loader_resolution,
            "dynamic_loader_api_names": self.dynamic_loader_api_names,
            "code_memory_operations": self.code_memory_operations,
            "dynamic_code_memory": self.dynamic_code_memory,
            "api_call_count": self.api_call_count,
            "api_tracking_used": self.api_tracking_used,
            "loads_user32": self.loads_user32,
            "ff25_stub_write": self.ff25_stub_write,
            "exitprocess_hook": self.exitprocess_hook,
            "create_thread_handoff": self.create_thread_handoff,
            "hidden_island_ref": self.hidden_island_ref,
            "hidden_island_targets": self.hidden_island_targets,
            "loader_core": self.loader_core,
            "score": round(self.score, 2),
            "notes": self.notes,
        }


def _mem_displacements(instructions: list[InstructionInfo]) -> set[int]:
    values: set[int] = set()
    for ins in instructions:
        for ref in ins.mem_refs:
            values.add(ref.displacement)
    return values


def _find_peb(instructions: list[InstructionInfo], is_64: bool) -> Optional[InstructionInfo]:
    segment = "gs" if is_64 else "fs"
    displacement = 0x60 if is_64 else 0x30
    for ins in instructions:
        for ref in ins.mem_refs:
            if ref.segment and ref.segment.lower() == segment and ref.displacement == displacement:
                return ins
    return None


def _find_ldr(
    instructions: list[InstructionInfo], peb_index: int, is_64: bool
) -> bool:
    ldr_disp = 0x18 if is_64 else 0x0C
    for ins in instructions[peb_index + 1 : peb_index + 9]:
        if not ins.mnemonic.startswith("mov"):
            continue
        for ref in ins.mem_refs:
            if ref.base and ref.displacement == ldr_disp:
                return True
    return False


def _find_list_walk(instructions: list[InstructionInfo], peb_index: int) -> bool:
    for ins in instructions[peb_index + 1 : peb_index + 20]:
        if ins.mnemonic == "lea" and any(
            ref.base and ref.displacement == 0x20 for ref in ins.mem_refs
        ):
            return True
    return False


def _find_hash_loop(
    instructions: list[InstructionInfo],
) -> tuple[bool, Optional[str]]:
    for index, ins in enumerate(instructions):
        if ins.mnemonic != "ror":
            continue
        operands = [part.strip() for part in ins.op_str.split(",")]
        if len(operands) != 2:
            continue
        try:
            amount = int(operands[1], 0)
        except ValueError:
            continue
        # 0xb (64-bit) and 0xd (32-bit) are the classic djb2-style rotations.
        if amount not in (0xB, 0xD):
            continue
        following = instructions[index + 1 : index + 3]
        if any(item.mnemonic == "add" for item in following):
            return True, ins.text()
    return False, None


def _find_ff25_stub(instructions: list[InstructionInfo]) -> bool:
    word_write = False
    zero_write = False
    for ins in instructions:
        if not ins.mnemonic.startswith("mov"):
            continue
        if 0x25FF in ins.immediates and any(
            ref.displacement == 0 for ref in ins.mem_refs
        ):
            word_write = True
        if (
            0 in ins.immediates
            and any(ref.displacement == 2 for ref in ins.mem_refs)
        ):
            zero_write = True
    return word_write and zero_write


def _find_island_reference(
    pe: PEInfo, ep_section: SectionInfo, islands
) -> list[int]:
    """Find a reference from the loader data to a hidden island."""
    targets: list[int] = []
    if not islands:
        return targets
    ranges = [
        (max(0, island.rva - 0x20), island.rva + island.size) for island in islands
    ]
    scan_end = min(len(ep_section.data), 0x2000)
    for offset, target_rva in find_rel32_call_targets(ep_section, 0, scan_end):
        for start, end in ranges:
            if start <= target_rva < end:
                targets.append(target_rva)
                break
    # Also look for an absolute pointer stored in the loader data.
    for island in islands:
        absolute = pe.rva_to_va(island.rva)
        needle = absolute.to_bytes(8, "little")
        index = pe.find_in_section(ep_section, needle, limit=scan_end)
        if index is not None:
            targets.append(island.rva)
    return sorted(set(targets))


def _find_export_parse(
    instructions: list[InstructionInfo],
) -> tuple[bool, list[int]]:
    """Detect the *sequence* of an export-directory walk.

    Merely seeing the constants 0x3c/0x88 in unrelated struct code is common,
    so the detector requires e_lfanew (0x3c), the export data directory
    (0x88), and at least three of the export array offsets to appear in a
    tight instruction window.
    """
    for index, ins in enumerate(instructions):
        if not any(ref.displacement == 0x3C for ref in ins.mem_refs):
            continue
        window = instructions[index + 1 : index + 41]
        for sub_index, item in enumerate(window):
            if not any(ref.displacement == 0x88 for ref in item.mem_refs):
                continue
            fields: set[int] = set()
            for later in window[sub_index + 1 : sub_index + 41]:
                for ref in later.mem_refs:
                    if ref.displacement in _EXPORT_FIELD_OFFSETS:
                        fields.add(ref.displacement)
            if len(fields) >= 3:
                found = sorted({0x3C, 0x88} | fields)
                return True, found
    return False, []


def analyze_loader(
    pe: PEInfo,
    disassembler: Optional[Disassembler],
    control_flow: ControlFlowAnalysis,
    section_analysis: Optional[SectionAnalysis] = None,
    *,
    api_analysis: Optional[object] = None,
    code_window: int = 0x4000,
) -> LoaderAnalysis:
    analysis = LoaderAnalysis()
    if disassembler is None or not disassembler.available or control_flow.cfg is None:
        analysis.notes.append("code analysis unavailable; loader analysis skipped")
        return analysis

    ep_section = pe.entry_point_section
    if ep_section is None:
        analysis.notes.append("entry point is outside every section")
        return analysis

    analysis.available = True
    instructions = control_flow.cfg.sorted_instructions()
    if not instructions:
        analysis.notes.append("no instructions decoded in the entry-point region")
        return analysis

    # ---- PEB / Ldr / list --------------------------------------------
    peb = _find_peb(instructions, pe.is_64)
    if peb is not None:
        analysis.peb_access = True
        analysis.peb_instruction = peb.text()
        peb_index = instructions.index(peb)
        analysis.ldr_access = _find_ldr(instructions, peb_index, pe.is_64)
        analysis.module_list_walk = _find_list_walk(instructions, peb_index)

    # ---- name hash loop ----------------------------------------------
    analysis.name_hash_loop, analysis.hash_instruction = _find_hash_loop(instructions)

    # ---- export parsing ----------------------------------------------
    analysis.export_parse, found_offsets = _find_export_parse(instructions)
    analysis.export_offsets_found = found_offsets

    # ---- dynamic calls -----------------------------------------------
    analysis.dynamic_calls = control_flow.indirect_calls

    # ---- API strings and user32 load ---------------------------------
    prefix_limit = 0x1000
    for name in _LOADER_API_NAMES:
        if find_string(ep_section, name, prefix_limit) is not None:
            analysis.api_names.append(name)

    if api_analysis is not None:
        analysis.api_tracking_used = bool(getattr(api_analysis, "available", False))
        analysis.resolved_api_names = list(
            getattr(api_analysis, "resolved_names", []) or []
        )
        analysis.referenced_api_names = sorted(
            getattr(api_analysis, "referenced_names", set()) or []
        )
        analysis.dynamic_api_names = list(
            getattr(api_analysis, "dynamic_names", []) or []
        )
        analysis.api_call_count = len(getattr(api_analysis, "calls", []) or [])
        resolved_modules = {
            (call.module or "").lower()
            for call in getattr(api_analysis, "calls", []) or []
            if getattr(call, "resolved", False) and getattr(call, "module", None)
        }
        analysis.loads_user32 = "user32.dll" in resolved_modules
    if not analysis.loads_user32:
        analysis.loads_user32 = (
            find_string(ep_section, "user32.dll", prefix_limit) is not None
        )

    # The provenance lists below are reporting/evidence context.  Merely
    # resolving CreateThread/ExitProcess through the IAT or GetProcAddress must
    # not turn a benign application into a higher-scoring sample, so new rules
    # only use them in combination with concrete loader behaviour.
    known_api_names = set(analysis.api_names)
    provenance_api_names = (
        set(analysis.resolved_api_names)
        | set(analysis.referenced_api_names)
        | set(analysis.dynamic_api_names)
    )

    # ---- runtime resolution of sensitive APIs -------------------------
    dynamic_loader_apis = set(analysis.dynamic_api_names) & _RUNTIME_LOADER_APIS
    if api_analysis is not None:
        for call in getattr(api_analysis, "calls", []) or []:
            if not getattr(call, "resolved", False):
                continue
            method = getattr(call, "method", "") or ""
            if method not in (
                "getprocaddress",
                "ldrgetprocedureaddress",
                "export_walk",
            ):
                continue
            name = getattr(call, "api_name", None)
            if name in _RUNTIME_LOADER_APIS:
                dynamic_loader_apis.add(name)
    analysis.dynamic_loader_api_names = sorted(dynamic_loader_apis)
    analysis.runtime_loader_resolution = bool(analysis.dynamic_loader_api_names)

    # ---- ExitProcess hook --------------------------------------------
    # The plaintext API-name list is kept for the legacy sample, but the new
    # variant encrypts its strings and reaches ExitProcess/VirtualProtect via
    # the appended import table.  Resolved/referenced API provenance is just
    # as concrete when the FF 25 stub write itself was observed.
    analysis.ff25_stub_write = _find_ff25_stub(instructions)
    exitprocess_known = (
        "ExitProcess" in known_api_names or "ExitProcess" in provenance_api_names
    )
    virtualprotect_known = (
        "VirtualProtect" in known_api_names
        or "VirtualProtect" in provenance_api_names
    )
    analysis.exitprocess_hook = (
        analysis.ff25_stub_write
        and exitprocess_known
        and virtualprotect_known
    )

    # ---- memory allocation / protection change -------------------------
    resolved_api_set = set(analysis.resolved_api_names) | set(
        analysis.dynamic_api_names
    )
    analysis.code_memory_operations = {"VirtualAlloc", "VirtualProtect"}.issubset(
        resolved_api_set
    )
    # VirtualAlloc/VirtualProtect are common in installers; only treat them as
    # loader evidence when combined with another loader behaviour.
    analysis.dynamic_code_memory = analysis.code_memory_operations and (
        analysis.runtime_loader_resolution or analysis.ff25_stub_write
    )

    # ---- CreateThread handoff ----------------------------------------
    # Look for a call whose lpStartAddress (r8) is an address inside the
    # entry-point section; that is the injected thread entry.  The legacy
    # sample reaches CreateThread through a register/indirect call, while the
    # new variant uses a direct IAT call resolved by the API tracker.
    for index, ins in enumerate(instructions):
        if not ins.is_call:
            continue
        record = None
        if api_analysis is not None and hasattr(api_analysis, "call_at"):
            record = api_analysis.call_at(ins.rva)
        record_name = getattr(record, "api_name", None) if record is not None else None
        legacy_candidate = bool(
            ins.is_indirect_call and "CreateThread" in known_api_names
        )
        resolved_create = bool(
            record_name == "CreateThread" and getattr(record, "resolved", False)
        )
        if not legacy_candidate and not resolved_create:
            continue
        if record_name and record_name != "CreateThread":
            continue
        if not legacy_candidate and resolved_create:
            # A direct IAT call to CreateThread is completely ordinary in a
            # single-section application; only treat it as loader hand-off
            # when the surrounding picture already looks like a loader.
            if not (
                analysis.ff25_stub_write
                or analysis.runtime_loader_resolution
                or (
                    section_analysis is not None
                    and getattr(
                        section_analysis, "ep_in_later_executable_section", False
                    )
                )
            ):
                continue
        args = snapshot_call_args(instructions, index, window=16)
        if args.arg0 is None or args.arg1 is None:
            continue
        arg2 = args.arg2
        if arg2 is None:
            continue
        if arg2.kind == "address" and arg2.value is not None:
            if ep_section.contains_rva(arg2.value):
                analysis.create_thread_handoff = True
                break
        if arg2.kind == "mem" and arg2.value is not None:
            pointer = read_pointer(ep_section, pe, arg2.value)
            pointer_rva = pe.va_to_rva(pointer) if pointer else None
            if pointer_rva is None:
                pointer_rva = resolve_stored_pointer(
                    instructions, pe, ep_section, arg2.value
                )
            if pointer_rva is not None and ep_section.contains_rva(pointer_rva):
                analysis.create_thread_handoff = True
                break

    # ---- hidden island reference -------------------------------------
    islands = section_analysis.hidden_islands if section_analysis else []
    analysis.hidden_island_targets = _find_island_reference(pe, ep_section, islands)
    analysis.hidden_island_ref = bool(analysis.hidden_island_targets)

    # ---- core determination ------------------------------------------
    analysis.loader_core = (
        analysis.peb_access
        and analysis.ldr_access
        and analysis.name_hash_loop
        and analysis.export_parse
    )

    # ---- score --------------------------------------------------------
    score = 0.0
    if analysis.peb_access:
        score += 1.0
    if analysis.ldr_access:
        score += 0.5
    if analysis.module_list_walk:
        score += 0.5
    if analysis.name_hash_loop:
        score += 1.0
    if analysis.export_parse:
        score += 1.0
    if analysis.dynamic_calls >= 3:
        score += 0.5
    if len(analysis.api_names) >= 3:
        score += 0.5
    if analysis.loads_user32:
        score += 0.25
    if analysis.ff25_stub_write:
        score += 0.5
    if analysis.exitprocess_hook:
        score += 0.5
    if analysis.hidden_island_ref:
        score += 0.5
    analysis.score = min(5.0, score)

    # ---- findings -----------------------------------------------------
    if analysis.peb_access:
        analysis.findings.append(
            Finding(
                id="LOADER_PEB_ACCESS",
                title="Entry code reads the Process Environment Block",
                description=(
                    "The entry-point code loads the PEB through the segment register "
                    "(gs:[0x60] on x64, fs:[0x30] on x86).  This is how a loader finds "
                    "already-loaded modules without using the import table."
                ),
                severity=STRONG,
                confidence=HIGH if analysis.ldr_access else MEDIUM,
                family="loader_core",
                module="loader",
                rva=pe.entry_point,
                file_offset=pe.rva_to_offset(pe.entry_point),
                section=ep_section.name,
                evidence=f"{analysis.peb_instruction}; ldr_access={analysis.ldr_access}",
                details={
                    "peb_instruction": analysis.peb_instruction,
                    "ldr_access": analysis.ldr_access,
                    "module_list_walk": analysis.module_list_walk,
                },
            )
        )

    if analysis.name_hash_loop:
        analysis.findings.append(
            Finding(
                id="LOADER_HASH_LOOP",
                title="Case-insensitive name hash loop (ror/add)",
                description=(
                    "A rotate-and-add hash loop is used to compare module or function "
                    "names.  This is a hallmark of runtime export resolution and is not "
                    "used by normal compiler-generated code."
                ),
                severity=STRONG,
                confidence=HIGH,
                family="loader_core",
                module="loader",
                evidence=f"hash instruction: {analysis.hash_instruction}",
                details={"hash_instruction": analysis.hash_instruction},
            )
        )

    if analysis.export_parse:
        analysis.findings.append(
            Finding(
                id="LOADER_EXPORT_PARSE",
                title="Manual export-directory parsing",
                description=(
                    "The code reads the PE export directory fields (0x3c/0x88 plus the "
                    "name/ordinal/function arrays at 0x18/0x1c/0x20/0x24).  This is a "
                    "hand-written GetProcAddress replacement."
                ),
                severity=STRONG,
                confidence=HIGH,
                family="loader_core",
                module="loader",
                evidence="offsets: " + ", ".join(f"0x{v:X}" for v in found_offsets),
                details={"offsets": found_offsets},
            )
        )

    if analysis.api_names:
        analysis.findings.append(
            Finding(
                id="LOADER_API_STRINGS",
                title="Resolved API name strings in the loader",
                description=(
                    "The loader contains API names as plain strings and resolves them "
                    "at runtime.  The names are generic Windows APIs, not sample-specific "
                    "markers."
                ),
                severity=WEAK,
                confidence=MEDIUM,
                family="loader_core",
                module="loader",
                section=ep_section.name,
                evidence=", ".join(analysis.api_names),
                details={"api_names": analysis.api_names},
            )
        )

    if analysis.exitprocess_hook:
        exitprocess_provenance = (
            "ExitProcess" in analysis.api_names
            or "ExitProcess" in analysis.resolved_api_names
            or "ExitProcess" in analysis.referenced_api_names
            or "ExitProcess" in analysis.dynamic_api_names
        )
        virtualprotect_provenance = (
            "VirtualProtect" in analysis.api_names
            or "VirtualProtect" in analysis.resolved_api_names
            or "VirtualProtect" in analysis.dynamic_api_names
        )
        analysis.findings.append(
            Finding(
                id="LOADER_FF25_HOOK",
                title="ExitProcess is hooked through a written FF 25 stub",
                description=(
                    "The loader changes page protection and writes an indirect jump "
                    "(FF 25 00 00 00 00) into an API address, redirecting ExitProcess.  "
                    "This is a concrete behavioural pattern, not just an API import."
                ),
                severity=STRONG,
                confidence=MEDIUM,
                family="loader_core",
                module="loader",
                evidence=(
                    f"ff25_stub={analysis.ff25_stub_write}, "
                    f"ExitProcess={exitprocess_provenance}, "
                    f"VirtualProtect={virtualprotect_provenance}"
                ),
                details={
                    "ff25_stub_write": analysis.ff25_stub_write,
                    "api_names": analysis.api_names,
                    "resolved_api_names": analysis.resolved_api_names,
                    "referenced_api_names": analysis.referenced_api_names,
                    "dynamic_api_names": analysis.dynamic_api_names,
                },
            )
        )

    if analysis.dynamic_code_memory:
        analysis.findings.append(
            Finding(
                id="LOADER_CODE_MEMORY",
                title="Executable memory is allocated/protected in a loader context",
                description=(
                    "The code resolves VirtualAlloc and VirtualProtect and allocates "
                    "or changes the protection of executable memory alongside runtime "
                    "API resolution or an ExitProcess hook.  Installers also use these "
                    "APIs, so this is scored only together with the loader context."
                ),
                severity=WEAK,
                confidence=MEDIUM,
                family="loader_core",
                module="loader",
                evidence=(
                    "VirtualAlloc and VirtualProtect resolved"
                    + ("; runtime API resolution" if analysis.runtime_loader_resolution else "")
                    + ("; FF 25 hook" if analysis.ff25_stub_write else "")
                ),
                details={
                    "code_memory_operations": analysis.code_memory_operations,
                    "runtime_loader_resolution": analysis.runtime_loader_resolution,
                    "dynamic_loader_api_names": analysis.dynamic_loader_api_names,
                    "resolved_api_names": analysis.resolved_api_names,
                    "dynamic_api_names": analysis.dynamic_api_names,
                },
            )
        )

    if analysis.hidden_island_ref:
        analysis.findings.append(
            Finding(
                id="LOADER_ISLAND_REF",
                title="Loader data references the hidden code island",
                description=(
                    "A relative call or stored pointer in the loader data targets the "
                    "low-entropy island hidden inside the high-entropy section.  This "
                    "links the loader to the hidden code."
                ),
                severity=WEAK,
                confidence=MEDIUM,
                family="hidden_island",
                module="loader",
                rva=analysis.hidden_island_targets[0],
                file_offset=pe.rva_to_offset(analysis.hidden_island_targets[0]),
                section=ep_section.name,
                evidence=", ".join(
                    f"0x{target:X}" for target in analysis.hidden_island_targets
                ),
                details={"targets": analysis.hidden_island_targets},
            )
        )

    if analysis.create_thread_handoff:
        analysis.findings.append(
            Finding(
                id="LOADER_THREAD_HANDOFF",
                title="CreateThread is given a start address inside the entry section",
                description=(
                    "A thread-creation call receives an address inside the appended "
                    "section as its start routine.  This is the hand-off from the loader "
                    "to the injected code."
                ),
                severity=WEAK,
                confidence=MEDIUM,
                family="loader_core",
                module="loader",
                section=ep_section.name,
                evidence="CreateThread-like call with lpStartAddress in the EP section",
            )
        )

    return analysis
