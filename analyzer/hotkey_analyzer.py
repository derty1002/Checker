"""Hotkey analysis: RegisterHotKey, the message loop and WM_HOTKEY handling.

The modifier registers a system-wide hotkey and waits for ``WM_HOTKEY`` in a
message loop, then starts a worker thread.  This module recognises that shape
inside the entry-point region:

* a four-argument call consistent with ``RegisterHotKey(NULL, id, mods, vk)``,
* a message loop with an indirect ``GetMessage``-style call,
* a comparison against ``WM_HOTKEY`` (0x312),
* a ``CreateThread``-style call after the comparison.

Argument recovery is deliberately static and bounded.  It walks backwards over
instructions that Capstone has already decoded and stops at calls or branches;
it never executes or loads the analysed file.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Optional

from .code_utils import CallArgs, read_pointer, resolve_stored_pointer, snapshot_call_args
from .control_flow_analyzer import ControlFlowAnalysis
from .disassembler import Disassembler, InstructionInfo
from .hotkey_recovery import (
    MOD_ALT,
    MOD_CONTROL,
    MOD_NOREPEAT,
    MOD_SHIFT,
    MOD_WIN,
    WM_HOTKEY,
    ApiReference,
    build_hotkey_info,
    decode_hotkey,
    decode_vk,
    identify_register_hotkey_call,
    is_legacy_strict_call,
    plausible_hotkey_shape,
    recover_hotkey_args,
)
from .loader_analyzer import LoaderAnalysis
from .models import (
    HIGH,
    MEDIUM,
    STRONG,
    WEAK,
    Finding,
    HotkeyInfo,
    PEInfo,
)
from .section_analyzer import SectionAnalysis


_MODIFIER_MASK = MOD_ALT | MOD_CONTROL | MOD_SHIFT | MOD_WIN | MOD_NOREPEAT


@dataclass
class HotkeyAnalysis:
    available: bool = False
    register_hotkey_call: bool = False
    resolved_hotkey_call: bool = False
    hotkey_call_rva: Optional[int] = None
    hotkey_id: Optional[int] = None
    modifiers: Optional[int] = None
    virtual_key: Optional[int] = None
    hotkey_name: Optional[str] = None
    message_loop: bool = False
    wm_hotkey_compare: bool = False
    wm_hotkey_rva: Optional[int] = None
    handler_thread_create: bool = False
    handler_address: Optional[int] = None
    hotkey_core: bool = False
    score: float = 0.0
    hotkeys: list[HotkeyInfo] = field(default_factory=list)
    findings: list[Finding] = field(default_factory=list)
    notes: list[str] = field(default_factory=list)

    @property
    def hotkey_count(self) -> int:
        return len(self.hotkeys)

    def to_dict(self) -> dict:
        return {
            "available": self.available,
            "register_hotkey_call": self.register_hotkey_call,
            "resolved_hotkey_call": self.resolved_hotkey_call,
            "hotkey_call_rva": self.hotkey_call_rva,
            "hotkey_call_rva_hex": (
                f"0x{self.hotkey_call_rva:X}"
                if self.hotkey_call_rva is not None
                else None
            ),
            "hotkey_id": self.hotkey_id,
            "modifiers": self.modifiers,
            "modifiers_hex": (
                f"0x{self.modifiers:X}" if self.modifiers is not None else None
            ),
            "virtual_key": self.virtual_key,
            "virtual_key_hex": (
                f"0x{self.virtual_key:X}" if self.virtual_key is not None else None
            ),
            "hotkey_name": self.hotkey_name,
            "hotkey_count": self.hotkey_count,
            "hotkeys": [item.to_dict() for item in self.hotkeys],
            "message_loop": self.message_loop,
            "wm_hotkey_compare": self.wm_hotkey_compare,
            "wm_hotkey_rva": self.wm_hotkey_rva,
            "wm_hotkey_rva_hex": (
                f"0x{self.wm_hotkey_rva:X}"
                if self.wm_hotkey_rva is not None
                else None
            ),
            "handler_thread_create": self.handler_thread_create,
            "handler_address": self.handler_address,
            "handler_address_hex": (
                f"0x{self.handler_address:X}"
                if self.handler_address is not None
                else None
            ),
            "hotkey_core": self.hotkey_core,
            "score": round(self.score, 2),
            "notes": self.notes,
        }


def _imm(args: Optional[object], kind: str = "imm") -> Optional[int]:
    if args is None:
        return None
    if getattr(args, "kind", None) != kind:
        return None
    return getattr(args, "value", None)


def _is_hotkey_call(args: CallArgs) -> bool:
    """Legacy shape check retained for callers and compatibility."""
    arg0 = _imm(args.arg0)
    arg1 = _imm(args.arg1)
    arg2 = _imm(args.arg2)
    arg3 = _imm(args.arg3)
    if arg0 is None or arg1 is None or arg2 is None or arg3 is None:
        return False
    if arg0 != 0:
        return False
    if not (1 <= arg1 <= 0xFFFF):
        return False
    if arg2 & ~_MODIFIER_MASK:
        return False
    if arg2 == 0:
        return False
    if not (1 <= arg3 <= 0xFF):
        return False
    return True


def _find_wm_hotkey(
    instructions: list[InstructionInfo],
) -> tuple[bool, Optional[int]]:
    for ins in instructions:
        if ins.mnemonic.startswith("cmp") and WM_HOTKEY in ins.immediates:
            return True, ins.rva
    return False, None


def _find_message_loop(
    instructions: list[InstructionInfo], wm_rva: Optional[int]
) -> bool:
    """Detect a backward branch whose range contains an indirect call."""
    if wm_rva is None:
        return False
    for index, ins in enumerate(instructions):
        if not ins.is_conditional_jump or ins.direct_target_va is None:
            continue
        image_base = ins.address - ins.rva
        target_rva = ins.direct_target_va - image_base
        if target_rva >= ins.rva:
            continue  # not a backward branch
        low = target_rva
        high = ins.rva + ins.size
        if not (low <= wm_rva < high):
            continue
        for item in instructions:
            if low <= item.rva < high and item.is_indirect_call:
                return True
    return False


def _find_handler_thread(
    instructions: list[InstructionInfo],
    wm_rva: Optional[int],
    pe: PEInfo,
    section,
    api_analysis: Optional[object] = None,
) -> tuple[bool, Optional[int]]:
    """Find a CreateThread-style call after the WM_HOTKEY comparison.

    The legacy sample reaches CreateThread through an indirect call with an
    explicit start RVA.  A compiler-generated wrapper may call the IAT slot
    directly and pass a thread start pointer spilled on the stack; the API
    tracker identifies that call, so its unresolved stack pointer is accepted
    as well.
    """
    if wm_rva is None:
        return False, None
    start_rva = wm_rva
    for index, ins in enumerate(instructions):
        if not ins.is_call or ins.rva < start_rva:
            continue
        record = (
            api_analysis.call_at(ins.rva)
            if api_analysis is not None and hasattr(api_analysis, "call_at")
            else None
        )
        record_name = getattr(record, "api_name", None) if record is not None else None
        resolved_thread = bool(
            record_name == "CreateThread" and getattr(record, "resolved", False)
        )
        if not ins.is_indirect_call and not resolved_thread:
            continue
        if record_name and record_name != "CreateThread":
            continue
        args = snapshot_call_args(instructions, index, window=16)
        if args.arg0 is None or args.arg1 is None:
            continue
        arg0 = _imm(args.arg0)
        arg1 = _imm(args.arg1)
        if arg0 != 0 or arg1 != 0:
            continue
        arg3 = _imm(args.arg3)
        if arg3 not in (0, None):
            continue
        arg2 = args.arg2
        if arg2 is None:
            continue
        handler: Optional[int] = None
        if arg2.kind == "address" and arg2.value is not None:
            handler = arg2.value
        elif arg2.kind == "mem" and arg2.value is not None:
            pointer = read_pointer(section, pe, arg2.value)
            if pointer:
                handler = pe.va_to_rva(pointer)
            if handler is None:
                handler = resolve_stored_pointer(
                    instructions, pe, section, arg2.value
                )
        if resolved_thread:
            if handler is None or section.contains_rva(handler):
                return True, handler
        elif handler is not None and section.contains_rva(handler):
            return True, handler
    return False, None


def _collect_dynamic_api_names(
    loader_analysis: Optional[LoaderAnalysis],
    import_analysis: Optional[object],
    api_analysis: Optional[object] = None,
) -> set[str]:
    names: set[str] = set()
    if loader_analysis is not None:
        names.update(getattr(loader_analysis, "api_names", []) or [])
        names.update(getattr(loader_analysis, "resolved_api_names", []) or [])
    if import_analysis is not None:
        names.update(getattr(import_analysis, "dynamic_api_names", []) or [])
    if api_analysis is not None:
        names.update(getattr(api_analysis, "resolved_names", []) or [])
        names.update(getattr(api_analysis, "dynamic_names", []) or [])
    return names


def _api_reference_from_record(record: object) -> ApiReference:
    """Convert the universal tracker's call record to the hotkey API view."""
    method = getattr(record, "method", "") or ""
    if method == "static_import_iat":
        source = "import"
    elif method in ("getprocaddress", "ldrgetprocedureaddress", "export_walk"):
        source = "dynamic_export"
    elif method == "unresolved_indirect":
        source = "dynamic_export_unresolved"
    else:
        source = "heuristic"
    name = getattr(record, "api_name", None) or "RegisterHotKey"
    arguments = getattr(record, "arguments", {}) or {}
    return ApiReference(
        name=name,
        source=source,
        resolved=bool(getattr(record, "resolved", False)),
        slot_rva=getattr(record, "slot_rva", None),
        string_rva=getattr(record, "string_rva", None),
        details={
            "method": method,
            "module": getattr(record, "module", None),
            "call_type": getattr(record, "call_type", None),
            "confidence": getattr(record, "confidence", None),
            "api_string": arguments.get("api_string"),
        },
    )


def _rich_hotkey_confirmed(item: object) -> bool:
    """Whether a tracked rich record is a scored, resolved hotkey call.

    Only dynamic resolution (GetProcAddress/LdrGetProcedureAddress/export
    walk) is promoted into the scoring gate.  A statically imported
    RegisterHotKey call is still reported by the rich record, but remains
    unscored so ordinary applications that import user32.dll directly do not
    gain new points from this rule.
    """
    if getattr(item, "api", None) != "RegisterHotKey":
        return False
    if getattr(item, "api_source", None) != "dynamic_export":
        return False
    resolution = getattr(item, "api_resolution", {}) or {}
    if not resolution.get("resolved", False):
        return False
    method = resolution.get("method") or (resolution.get("details") or {}).get("method")
    if method and method not in (
        "getprocaddress",
        "ldrgetprocedureaddress",
        "export_walk",
    ):
        return False
    if getattr(item, "confidence", "") != "HIGH":
        return False
    if getattr(item, "modifiers", None) is None:
        return False
    if getattr(item, "virtual_key", None) is None:
        return False
    if not getattr(item, "wm_hotkey_linked", False):
        return False
    if not getattr(item, "message_loop", False):
        return False
    return True


def analyze_hotkey(
    pe: PEInfo,
    disassembler: Optional[Disassembler],
    control_flow: ControlFlowAnalysis,
    loader_analysis: Optional[LoaderAnalysis] = None,
    section_analysis: Optional[SectionAnalysis] = None,
    import_analysis: Optional[object] = None,
    api_analysis: Optional[object] = None,
) -> HotkeyAnalysis:
    analysis = HotkeyAnalysis()
    if (
        disassembler is None
        or not disassembler.available
        or control_flow is None
        or control_flow.cfg is None
    ):
        analysis.notes.append("code analysis unavailable; hotkey analysis skipped")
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

    dynamic_api_names = _collect_dynamic_api_names(
        loader_analysis, import_analysis, api_analysis
    )
    has_register_string = "RegisterHotKey" in dynamic_api_names
    loader_export_parse = bool(
        getattr(loader_analysis, "export_parse", False) if loader_analysis else False
    )

    # ---- message loop / WM_HOTKEY ------------------------------------
    analysis.wm_hotkey_compare, analysis.wm_hotkey_rva = _find_wm_hotkey(instructions)
    analysis.message_loop = _find_message_loop(instructions, analysis.wm_hotkey_rva)

    # ---- handler thread ----------------------------------------------
    analysis.handler_thread_create, analysis.handler_address = _find_handler_thread(
        instructions,
        analysis.wm_hotkey_rva,
        pe,
        ep_section,
        api_analysis=api_analysis,
    )

    # ---- RegisterHotKey calls and argument recovery -------------------
    strict_primary: Optional[tuple[int, object]] = None
    hotkeys: list[HotkeyInfo] = []
    seen_rvas: set[int] = set()
    for index, ins in enumerate(instructions):
        if not ins.is_call:
            continue
        args = recover_hotkey_args(instructions, index, pe)
        if is_legacy_strict_call(args) and strict_primary is None:
            strict_primary = (index, args)

        api: Optional[ApiReference] = None
        tracker_record = (
            api_analysis.call_at(ins.rva)
            if api_analysis is not None and hasattr(api_analysis, "call_at")
            else None
        )
        if tracker_record is not None and getattr(tracker_record, "api_name", None):
            if tracker_record.api_name != "RegisterHotKey":
                # A known call to a different API is not a hotkey call, even
                # if its argument shape happens to look similar.
                continue
            api = _api_reference_from_record(tracker_record)
        if api is None:
            api = identify_register_hotkey_call(
                ins,
                index,
                instructions,
                pe,
                dynamic_api_names=dynamic_api_names,
                loader_export_parse=loader_export_parse,
            )
        if api.source == "dynamic_export_unresolved":
            # The API name is present dynamically, but the slot could not be
            # tied to a GetProcAddress call.  A complete combination is still
            # worth a low-confidence report; partial arguments additionally
            # require the WM_HOTKEY path.
            complete_combo = (
                args.arg0.value == 0
                and args.arg2.complete
                and args.arg3.complete
            )
            if not (
                complete_combo
                or (
                    analysis.wm_hotkey_compare
                    and analysis.message_loop
                    and plausible_hotkey_shape(args, api)
                )
            ):
                continue
        if api.source == "heuristic":
            # Without API identity, only a full WM_HOTKEY path makes a
            # four-argument shape worth reporting as a low-confidence hint.
            if not (
                analysis.wm_hotkey_compare
                and analysis.message_loop
                and plausible_hotkey_shape(args, api)
            ):
                continue
        if not plausible_hotkey_shape(args, api):
            continue
        if ins.rva in seen_rvas:
            continue
        seen_rvas.add(ins.rva)
        hotkeys.append(
            build_hotkey_info(
                args,
                api,
                call_rva=ins.rva,
                wm_hotkey_linked=analysis.wm_hotkey_compare,
                wm_hotkey_rva=analysis.wm_hotkey_rva,
                message_loop=analysis.message_loop,
                handler_thread_create=analysis.handler_thread_create,
                handler_address=analysis.handler_address,
            )
        )

    analysis.hotkeys = sorted(hotkeys, key=lambda item: item.call_rva or 0)

    # The legacy primary fields keep the old immediate-only behaviour for
    # samples that satisfy it.  When the legacy gate is absent, a resolved
    # dynamic-hotkey record linked to the WM_HOTKEY loop promotes the same
    # scoring evidence from the tracked provenance instead of from immediate
    # operand recovery.
    if strict_primary is not None:
        index, args = strict_primary
        analysis.register_hotkey_call = True
        analysis.hotkey_call_rva = instructions[index].rva
        analysis.hotkey_id = args.arg1.value
        analysis.modifiers = args.arg2.value
        analysis.virtual_key = args.arg3.value
        if analysis.modifiers is not None and analysis.virtual_key is not None:
            analysis.hotkey_name = decode_hotkey(
                analysis.modifiers, analysis.virtual_key
            )
    else:
        confirmed = [
            item for item in analysis.hotkeys if _rich_hotkey_confirmed(item)
        ]
        if confirmed:
            primary = confirmed[0]
            analysis.resolved_hotkey_call = True
            analysis.hotkey_call_rva = primary.call_rva
            analysis.hotkey_id = primary.hotkey_id
            analysis.modifiers = primary.modifiers
            analysis.virtual_key = primary.virtual_key
            analysis.hotkey_name = primary.hotkey_name

    primary_register = bool(
        analysis.register_hotkey_call or analysis.resolved_hotkey_call
    )

    # ---- core determination ------------------------------------------
    analysis.hotkey_core = (
        primary_register
        and analysis.wm_hotkey_compare
        and analysis.message_loop
        and (has_register_string or analysis.handler_thread_create)
    )

    # ---- score --------------------------------------------------------
    score = 0.0
    if primary_register:
        score += 1.5
    if analysis.wm_hotkey_compare:
        score += 1.0
    if analysis.message_loop:
        score += 0.75
    if analysis.handler_thread_create:
        score += 0.5
    if analysis.hotkey_name:
        score += 0.25
    analysis.score = min(4.0, score)

    # ---- findings -----------------------------------------------------
    if primary_register:
        call_rva = analysis.hotkey_call_rva
        primary = next(
            (item for item in analysis.hotkeys if item.call_rva == call_rva),
            analysis.hotkeys[0] if analysis.hotkeys else None,
        )
        analysis.findings.append(
            Finding(
                id="HOTKEY_REGISTER",
                title="RegisterHotKey-style call with decoded arguments",
                description=(
                    "A four-argument call is set up exactly like "
                    "RegisterHotKey(hWnd=NULL, id, fsModifiers, vk).  The hotkey is "
                    "registered from the entry-point region."
                ),
                severity=STRONG,
                confidence=(
                    HIGH if (has_register_string or analysis.resolved_hotkey_call) else MEDIUM
                ),
                family="hotkey_core",
                module="hotkey",
                rva=call_rva,
                file_offset=pe.rva_to_offset(call_rva) if call_rva is not None else None,
                section=ep_section.name,
                evidence=(
                    f"hotkey={analysis.hotkey_name or '?'} "
                    f"(modifiers=0x{analysis.modifiers or 0:X}, "
                    f"vk=0x{analysis.virtual_key or 0:X}, id={analysis.hotkey_id})"
                ),
                details={
                    "hotkey_id": analysis.hotkey_id,
                    "modifiers": analysis.modifiers,
                    "virtual_key": analysis.virtual_key,
                    "hotkey_name": analysis.hotkey_name,
                    "hotkeys": [item.to_dict() for item in analysis.hotkeys],
                    "primary_api_source": primary.api_source if primary else None,
                    "resolved_hotkey_call": analysis.resolved_hotkey_call,
                },
            )
        )

    if analysis.wm_hotkey_compare:
        analysis.findings.append(
            Finding(
                id="HOTKEY_WM_HOTKEY",
                title="Message loop compares against WM_HOTKEY (0x312)",
                description=(
                    "A message field is compared with WM_HOTKEY, which is how a hotkey "
                    "handler dispatches on the registered key."
                ),
                severity=STRONG,
                confidence=HIGH,
                family="hotkey_core",
                module="hotkey",
                rva=analysis.wm_hotkey_rva,
                file_offset=(
                    pe.rva_to_offset(analysis.wm_hotkey_rva)
                    if analysis.wm_hotkey_rva is not None
                    else None
                ),
                section=ep_section.name,
                evidence=f"cmp ..., 0x{WM_HOTKEY:X} at RVA 0x{analysis.wm_hotkey_rva:X}",
            )
        )

    if analysis.message_loop:
        analysis.findings.append(
            Finding(
                id="HOTKEY_MESSAGE_LOOP",
                title="Message pump surrounds the WM_HOTKEY comparison",
                description=(
                    "A backward branch encloses an indirect call and the WM_HOTKEY "
                    "comparison, which is the GetMessage/Translate/Dispatch loop of a "
                    "hotkey listener."
                ),
                severity=STRONG,
                confidence=HIGH,
                family="hotkey_core",
                module="hotkey",
                section=ep_section.name,
                evidence="backward branch containing indirect call and WM_HOTKEY check",
            )
        )

    if analysis.handler_thread_create:
        handler = analysis.handler_address
        analysis.findings.append(
            Finding(
                id="HOTKEY_HANDLER_THREAD",
                title="Hotkey handler starts a worker thread",
                description=(
                    "After the WM_HOTKEY comparison the code calls a thread-creation API.  "
                    "In the legacy sample the start address is an explicit RVA inside the "
                    "entry-point section; a compiled wrapper may instead pass a pointer "
                    "spilled on the stack."
                ),
                severity=WEAK,
                confidence=MEDIUM,
                family="hotkey_core",
                module="hotkey",
                rva=handler,
                file_offset=pe.rva_to_offset(handler) if handler is not None else None,
                section=ep_section.name,
                evidence=(
                    f"thread start address 0x{handler:X}"
                    if handler is not None
                    else "CreateThread call after WM_HOTKEY (start pointer on stack)"
                ),
                details={"handler_address": handler},
            )
        )

    return analysis
