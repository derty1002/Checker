"""Static API-origin tracking.

The detector must never execute or load an analysed file.  This module is a
small, bounded abstract interpreter over the instructions that Capstone has
already decoded.  It follows the *origin* of function pointers instead of
hard-coding a specific register or a specific API:

* a direct import-table slot (``call [rip+IAT]``),
* a pointer returned by ``GetProcAddress`` or ``LdrGetProcedureAddress``,
* a pointer moved through registers,
* a pointer spilled to the stack or to a writable slot and loaded again,
* a pointer called through a register or through memory.

Values are tracked per basic block.  At a control-flow join a fact survives
only when every predecessor agrees, so an API pointer is never silently moved
from an unrelated branch or from a called function's caller state.  Unknown
values stay unknown; the tracker does not invent an API name.

The result is used by the hotkey and loader analysers and is reported in
verbose/JSON output.  It is deliberately not a scoring rule on its own:
resolving an API dynamically is not evidence of malicious modification.
"""

from __future__ import annotations

import re
from dataclasses import dataclass, field
from typing import Any, Optional

from .control_flow_analyzer import ControlFlowAnalysis
from .disassembler import Disassembler, InstructionInfo, MemRef
from .hotkey_recovery import (
    _parse_immediate,
    _read_ascii_at_rva,
    _read_int_at_rva,
    _reg_info,
    _split_operands,
    _width_from_text,
    recover_hotkey_args,
)
from .models import (
    HIGH,
    INFO,
    LOW,
    MEDIUM,
    WEAK,
    Finding,
    PEInfo,
)


# APIs whose identity is particularly useful to the rest of the detector.
# The tracker does not restrict itself to this list; the list only keeps the
# verbose report focused.
_REPORT_API_NAMES = {
    "RegisterHotKey", "UnregisterHotKey",
    "GetMessageA", "GetMessageW", "PeekMessageA", "PeekMessageW",
    "DispatchMessageA", "DispatchMessageW", "TranslateMessage",
    "VirtualAlloc", "VirtualAllocEx", "VirtualProtect", "VirtualProtectEx",
    "VirtualFree", "VirtualFreeEx",
    "CreateThread", "CreateRemoteThread", "CreateRemoteThreadEx",
    "NtCreateThreadEx", "RtlCreateUserThread", "ResumeThread",
    "SetThreadContext", "WaitForSingleObject", "CloseHandle",
    "LoadLibraryA", "LoadLibraryW", "LoadLibraryExA", "LoadLibraryExW",
    "GetProcAddress", "GetModuleHandleA", "GetModuleHandleW",
    "LdrGetProcedureAddress", "LdrLoadDll",
    "ExitProcess", "TerminateProcess",
}

_RESOLVER_APIS = {
    "GetProcAddress",
    "GetModuleHandleA",
    "GetModuleHandleW",
    "LoadLibraryA",
    "LoadLibraryW",
    "LoadLibraryExA",
    "LoadLibraryExW",
    "LdrGetProcedureAddress",
    "LdrLoadDll",
}

_MODULE_APIS = {
    "LoadLibraryA",
    "LoadLibraryW",
    "LoadLibraryExA",
    "LoadLibraryExW",
    "GetModuleHandleA",
    "GetModuleHandleW",
    "LdrLoadDll",
}

_API_NAME_RE = re.compile(r"^[A-Za-z_][A-Za-z0-9_@?$]{2,127}$")

_VOLATILE_X64 = {"rax", "rcx", "rdx", "r8", "r9", "r10", "r11"}
_VOLATILE_X86 = {"eax", "ecx", "edx"}


@dataclass
class ApiCallRecord:
    """One call whose target was (or may have been) a Windows API."""

    call_rva: int
    call_type: str = "unknown"  # direct | import_iat | indirect_register | indirect_memory
    api_name: Optional[str] = None
    resolved: bool = False
    method: str = "unresolved"  # static_import_iat | getprocaddress | ...
    module: Optional[str] = None
    slot_rva: Optional[int] = None
    string_rva: Optional[int] = None
    register: Optional[str] = None
    confidence: str = LOW
    arguments: dict[str, Any] = field(default_factory=dict)
    arguments_complete: bool = False
    notes: list[str] = field(default_factory=list)

    def to_dict(self) -> dict[str, Any]:
        return {
            "call_rva": self.call_rva,
            "call_rva_hex": f"0x{self.call_rva:X}",
            "call_type": self.call_type,
            "api_name": self.api_name,
            "resolved": self.resolved,
            "method": self.method,
            "module": self.module,
            "slot_rva": self.slot_rva,
            "slot_rva_hex": (
                f"0x{self.slot_rva:X}" if self.slot_rva is not None else None
            ),
            "string_rva": self.string_rva,
            "string_rva_hex": (
                f"0x{self.string_rva:X}" if self.string_rva is not None else None
            ),
            "register": self.register,
            "confidence": self.confidence,
            "arguments": _json_safe(self.arguments),
            "arguments_complete": self.arguments_complete,
            "notes": list(self.notes),
        }

    @classmethod
    def from_dict(cls, payload: dict[str, Any]) -> "ApiCallRecord":
        return cls(
            call_rva=int(payload.get("call_rva", 0) or 0),
            call_type=payload.get("call_type", "unknown"),
            api_name=payload.get("api_name"),
            resolved=bool(payload.get("resolved", False)),
            method=payload.get("method", "unresolved"),
            module=payload.get("module"),
            slot_rva=payload.get("slot_rva"),
            string_rva=payload.get("string_rva"),
            register=payload.get("register"),
            confidence=payload.get("confidence", LOW),
            arguments=dict(payload.get("arguments") or {}),
            arguments_complete=bool(payload.get("arguments_complete", False)),
            notes=list(payload.get("notes", [])),
        )


@dataclass
class ApiAnalysis:
    available: bool = False
    calls: list[ApiCallRecord] = field(default_factory=list)
    call_by_rva: dict[int, ApiCallRecord] = field(default_factory=dict)
    referenced_names: set[str] = field(default_factory=set)
    indirect_call_count: int = 0
    notes: list[str] = field(default_factory=list)
    findings: list[Finding] = field(default_factory=list)

    @property
    def resolved_names(self) -> list[str]:
        return sorted(
            {
                call.api_name
                for call in self.calls
                if call.api_name and call.resolved
            }
        )

    @property
    def dynamic_calls(self) -> list[ApiCallRecord]:
        return [
            call
            for call in self.calls
            if call.api_name and call.resolved and call.method in {
                "getprocaddress", "ldrgetprocedureaddress", "export_walk"
            }
        ]

    @property
    def dynamic_names(self) -> list[str]:
        return sorted({call.api_name for call in self.dynamic_calls if call.api_name})

    def call_at(self, rva: int) -> Optional[ApiCallRecord]:
        return self.call_by_rva.get(rva)

    def _record(self, record: ApiCallRecord) -> None:
        previous = self.call_by_rva.get(record.call_rva)
        if previous is not None:
            # The same call can be reached by several paths.  A target that is
            # known on one path and unknown/different on another is ambiguous;
            # keeping the "best" record would silently propagate a pointer from
            # one branch into the whole join.  Preserve the ambiguity instead.
            if previous.method == "ambiguous_indirect":
                return
            same_resolution = (
                previous.resolved == record.resolved
                and previous.api_name == record.api_name
                and previous.method == record.method
            )
            if not same_resolution:
                ambiguous = ApiCallRecord(
                    call_rva=record.call_rva,
                    call_type=record.call_type or previous.call_type,
                    api_name=None,
                    resolved=False,
                    method="ambiguous_indirect",
                    register=record.register or previous.register,
                    confidence=LOW,
                    notes=[
                        "conflicting call targets across control-flow paths",
                        f"first={previous.api_name or previous.method}",
                        f"second={record.api_name or record.method}",
                    ],
                )
                self.call_by_rva[record.call_rva] = ambiguous
                try:
                    self.calls.remove(previous)
                except ValueError:
                    pass
                self.calls.append(ambiguous)
                return
            if _record_rank(previous) >= _record_rank(record):
                return
        self.call_by_rva[record.call_rva] = record
        if previous is not None:
            try:
                self.calls.remove(previous)
            except ValueError:
                pass
        self.calls.append(record)
        if record.api_name and record.resolved:
            self.referenced_names.add(record.api_name)

    def to_dict(self) -> dict[str, Any]:
        calls = sorted(self.calls, key=lambda item: item.call_rva)
        return {
            "available": self.available,
            "call_count": len(calls),
            "indirect_call_count": self.indirect_call_count,
            "resolved_names": self.resolved_names,
            "dynamic_names": self.dynamic_names,
            "referenced_names": sorted(self.referenced_names),
            "calls": [call.to_dict() for call in calls],
            "notes": list(self.notes),
        }

    @classmethod
    def from_dict(cls, payload: dict[str, Any]) -> "ApiAnalysis":
        analysis = cls(
            available=bool(payload.get("available", False)),
            indirect_call_count=int(payload.get("indirect_call_count", 0) or 0),
            notes=list(payload.get("notes", [])),
        )
        for item in payload.get("calls", []):
            if isinstance(item, dict):
                record = ApiCallRecord.from_dict(item)
                analysis.calls.append(record)
                analysis.call_by_rva[record.call_rva] = record
        analysis.referenced_names = set(payload.get("referenced_names") or [])
        return analysis


def _record_rank(record: ApiCallRecord) -> tuple[int, int, int]:
    return (
        1 if record.api_name and record.resolved else 0,
        1 if record.arguments_complete else 0,
        len(record.arguments),
    )


def _json_safe(value: Any) -> Any:
    if isinstance(value, bytes):
        return value.hex()
    if isinstance(value, dict):
        return {str(key): _json_safe(item) for key, item in value.items()}
    if isinstance(value, (list, tuple, set)):
        return [_json_safe(item) for item in value]
    return value


@dataclass(frozen=True)
class _Value:
    """An abstract value kept by the interpreter."""

    kind: str = "unknown"  # scalar | static_address | stack_address | api | module
    value: Optional[int] = None
    name: Optional[str] = None
    module: Optional[str] = None
    method: Optional[str] = None
    string_rva: Optional[int] = None
    slot_rva: Optional[int] = None
    stack_disp: Optional[int] = None
    confidence: str = LOW

    @property
    def known(self) -> bool:
        return self.kind != "unknown"


_UNKNOWN = _Value()


@dataclass
class _State:
    regs: dict[str, _Value] = field(default_factory=dict)
    mem: dict[tuple[str, int], _Value] = field(default_factory=dict)
    stack_delta: Optional[int] = 0

    def clone(self) -> "_State":
        return _State(dict(self.regs), dict(self.mem), self.stack_delta)


def _merge_states(old: Optional[_State], new: _State) -> tuple[_State, bool]:
    if old is None:
        return new.clone(), True
    merged = _State()
    merged.stack_delta = (
        old.stack_delta if old.stack_delta == new.stack_delta else None
    )
    for key in set(old.regs) | set(new.regs):
        left = old.regs.get(key)
        right = new.regs.get(key)
        if left is not None and left == right:
            merged.regs[key] = left
    for key in set(old.mem) | set(new.mem):
        left = old.mem.get(key)
        right = new.mem.get(key)
        if left is not None and left == right:
            merged.mem[key] = left
    changed = (
        merged.regs != old.regs
        or merged.mem != old.mem
        or merged.stack_delta != old.stack_delta
    )
    return merged, changed


def _reg_name(text: str) -> Optional[str]:
    info = _reg_info(text.strip())
    return info.canonical if info is not None else None


def _read_reg(state: _State, name: str) -> _Value:
    canonical = _reg_name(name)
    if canonical is None:
        return _UNKNOWN
    if canonical == "rsp":
        if state.stack_delta is None:
            return _UNKNOWN
        return _Value(kind="stack_address", value=-state.stack_delta)
    return state.regs.get(canonical, _UNKNOWN)


def _write_reg(state: _State, name: str, value: _Value) -> None:
    canonical = _reg_name(name)
    if canonical is None:
        return
    if canonical == "rsp":
        # A computed stack pointer is not tracked by this bounded evaluator.
        state.stack_delta = None
        return
    if value.kind == "unknown":
        state.regs.pop(canonical, None)
    else:
        state.regs[canonical] = value


def _static_rva(pe: PEInfo, value: Optional[int]) -> Optional[int]:
    if value is None:
        return None
    if 0 <= value - pe.image_base < pe.size_of_image:
        return value - pe.image_base
    if 0 <= value < pe.size_of_image:
        return value
    return None


def _read_bytes_at_rva(pe: PEInfo, rva: int, length: int) -> Optional[bytes]:
    if length <= 0 or length > 4096:
        return None
    section = pe.section_by_rva(rva)
    if section is None:
        return None
    offset = section.rva_to_offset(rva)
    if offset is None:
        return None
    start = offset - section.pointer_to_raw_data
    data = section.data
    if start < 0 or start + length > len(data):
        return None
    return bytes(data[start:start + length])


def _read_ascii(pe: PEInfo, rva: int, limit: int = 128) -> Optional[str]:
    raw = _read_bytes_at_rva(pe, rva, limit)
    if raw is None:
        return None
    raw = raw.split(b"\x00", 1)[0].rstrip(b" \t\r\n")
    if not raw or len(raw) > 127:
        return None
    try:
        text = raw.decode("ascii")
    except UnicodeDecodeError:
        return None
    if not all(32 <= ord(char) < 127 for char in text):
        return None
    return text


def _addr_key(
    ins: InstructionInfo,
    ref: MemRef,
    state: _State,
    pe: PEInfo,
) -> Optional[tuple[str, int]]:
    base = (ref.base or "").lower()
    index = (ref.index or "").lower()
    if base in ("rip", "eip"):
        return ("rva", ins.rva + ins.size + ref.displacement)
    if not base and not index:
        displacement = ref.displacement
        if displacement >= pe.image_base:
            displacement -= pe.image_base
        if displacement >= 0:
            return ("rva", displacement)
        return None

    offset = ref.displacement
    if index:
        index_value = _read_reg(state, index)
        if index_value.kind != "scalar" or index_value.value is None:
            return None
        offset += index_value.value * (ref.scale or 1)

    if base in ("rsp", "esp"):
        if state.stack_delta is None:
            return None
        return ("stack", offset - state.stack_delta)

    if not base:
        return None
    base_value = _read_reg(state, base)
    if base_value.kind == "static_address" and base_value.value is not None:
        return ("rva", base_value.value + offset)
    if base_value.kind == "stack_address" and base_value.value is not None:
        return ("stack", base_value.value + offset)
    if base_value.kind == "scalar" and base_value.value is not None:
        rva = _static_rva(pe, base_value.value + offset)
        if rva is not None:
            return ("rva", rva)
    return None


def _read_memory(
    ins: InstructionInfo,
    ref: MemRef,
    state: _State,
    pe: PEInfo,
    analysis: ApiAnalysis,
    width: Optional[int] = None,
) -> _Value:
    key = _addr_key(ins, ref, state, pe)
    if key is None:
        return _UNKNOWN
    if key in state.mem:
        return state.mem[key]

    if key[0] == "rva":
        entry = pe.import_iat_rvas().get(key[1])
        if entry is not None and entry.name:
            value = _Value(
                kind="api",
                name=entry.name,
                module=entry.dll,
                method="static_import_iat",
                slot_rva=key[1],
                confidence=HIGH,
            )
            analysis.referenced_names.add(entry.name)
            return value
        size = width or ref.size or 0
        if size in (1, 2, 4, 8):
            raw = _read_int_at_rva(pe, key[1], size)
            if raw is not None:
                return _Value(kind="scalar", value=raw)
    return _UNKNOWN


def _write_memory(
    ins: InstructionInfo,
    ref: MemRef,
    state: _State,
    pe: PEInfo,
    value: _Value,
) -> None:
    key = _addr_key(ins, ref, state, pe)
    if key is None:
        return
    if value.kind == "unknown":
        state.mem.pop(key, None)
    else:
        state.mem[key] = value


def _eval_operand(
    text: str,
    ins: InstructionInfo,
    state: _State,
    pe: PEInfo,
    analysis: ApiAnalysis,
    *,
    width: Optional[int] = None,
) -> _Value:
    text = text.strip()
    if not text:
        return _UNKNOWN
    if "[" in text:
        ref = ins.mem_refs[0] if ins.mem_refs else None
        if ref is None:
            return _UNKNOWN
        return _read_memory(ins, ref, state, pe, analysis, width)
    immediate = _parse_immediate(text)
    if immediate is not None:
        return _Value(kind="scalar", value=immediate)
    canonical = _reg_name(text)
    if canonical is not None:
        return _read_reg(state, canonical)
    return _UNKNOWN


def _eval_lea(
    ins: InstructionInfo,
    state: _State,
    pe: PEInfo,
) -> _Value:
    if not ins.mem_refs:
        return _UNKNOWN
    ref = ins.mem_refs[0]
    base = (ref.base or "").lower()
    index = (ref.index or "").lower()
    if base in ("rip", "eip"):
        return _Value(
            kind="static_address",
            value=ins.rva + ins.size + ref.displacement,
        )
    if base in ("rsp", "esp"):
        if state.stack_delta is None:
            return _UNKNOWN
        return _Value(
            kind="stack_address",
            value=ref.displacement - state.stack_delta,
            stack_disp=ref.displacement,
        )

    offset = ref.displacement
    if index:
        index_value = _read_reg(state, index)
        if index_value.kind != "scalar" or index_value.value is None:
            return _UNKNOWN
        offset += index_value.value * (ref.scale or 1)
    if not base:
        rva = _static_rva(pe, offset)
        return _Value(kind="static_address", value=rva) if rva is not None else _UNKNOWN
    base_value = _read_reg(state, base)
    if base_value.kind == "static_address" and base_value.value is not None:
        return _Value(kind="static_address", value=base_value.value + offset)
    if base_value.kind == "stack_address" and base_value.value is not None:
        return _Value(
            kind="stack_address",
            value=base_value.value + offset,
            stack_disp=(
                (base_value.stack_disp or 0) + offset
                if base_value.stack_disp is not None
                else None
            ),
        )
    if base_value.kind == "scalar" and base_value.value is not None:
        return _Value(kind="scalar", value=base_value.value + offset)
    return _UNKNOWN


def _scalar_operation(
    mnemonic: str,
    left: _Value,
    right: _Value,
) -> _Value:
    if left.kind != "scalar" or right.kind != "scalar":
        return _UNKNOWN
    if left.value is None or right.value is None:
        return _UNKNOWN
    if mnemonic == "add":
        result = left.value + right.value
    elif mnemonic == "sub":
        result = left.value - right.value
    elif mnemonic == "and":
        result = left.value & right.value
    elif mnemonic == "or":
        result = left.value | right.value
    elif mnemonic == "xor":
        result = left.value ^ right.value
    else:
        return _UNKNOWN
    return _Value(kind="scalar", value=result & ((1 << 64) - 1))


def _is_memory(text: str) -> bool:
    return "[" in text


def _call_type(ins: InstructionInfo) -> tuple[str, Optional[str]]:
    if ins.direct_target_va is not None:
        return "direct", None
    if ins.mem_refs:
        return "indirect_memory", None
    operands = _split_operands(ins.op_str)
    register = None
    if operands:
        canonical = _reg_name(operands[0])
        if canonical is not None:
            register = canonical
    return "indirect_register", register


def _resolve_import_thunk(pe: PEInfo, rva: int) -> Optional[tuple[int, str, str]]:
    """Resolve a tiny ``jmp [rip+IAT]`` thunk to its import."""
    raw = _read_bytes_at_rva(pe, rva, 16)
    if raw is None:
        return None
    slot: Optional[int] = None
    if len(raw) >= 6 and raw[:2] == b"\xff\x25":
        displacement = int.from_bytes(raw[2:6], "little", signed=True)
        slot = rva + 6 + displacement
    elif len(raw) >= 7 and raw[:3] == b"\x48\xff\x25":
        displacement = int.from_bytes(raw[3:7], "little", signed=True)
        slot = rva + 7 + displacement
    if slot is None:
        return None
    entry = pe.import_iat_rvas().get(slot)
    if entry is None or not entry.name:
        return None
    return slot, entry.name, entry.dll


def _call_target_value(
    ins: InstructionInfo,
    state: _State,
    pe: PEInfo,
    analysis: ApiAnalysis,
) -> tuple[_Value, str, Optional[str]]:
    call_type, register = _call_type(ins)
    if ins.direct_target_va is not None:
        target = pe.va_to_rva(ins.direct_target_va)
        if target is not None:
            thunk = _resolve_import_thunk(pe, target)
            if thunk is not None:
                slot, name, module = thunk
                return (
                    _Value(
                        kind="api",
                        name=name,
                        module=module,
                        method="static_import_iat",
                        slot_rva=slot,
                        confidence=HIGH,
                    ),
                    "import_iat",
                    None,
                )
        return _UNKNOWN, call_type, register

    if ins.mem_refs:
        ref = ins.mem_refs[0]
        value = _read_memory(ins, ref, state, pe, analysis)
        key = _addr_key(ins, ref, state, pe)
        if value.kind == "api":
            if key is not None and key[0] == "rva":
                return value, "import_iat" if value.method == "static_import_iat" else "indirect_memory", None
            return value, "indirect_memory", None
        if value.kind == "scalar" and value.value is not None:
            slot_rva = _static_rva(pe, value.value)
            if slot_rva is not None:
                entry = pe.import_iat_rvas().get(slot_rva)
                if entry is not None and entry.name:
                    analysis.referenced_names.add(entry.name)
                    return (
                        _Value(
                            kind="api",
                            name=entry.name,
                            module=entry.dll,
                            method="static_import_iat",
                            slot_rva=slot_rva,
                            confidence=HIGH,
                        ),
                        "indirect_memory",
                        None,
                    )
        return _UNKNOWN, "indirect_memory", None

    if register is not None:
        return _read_reg(state, register), "indirect_register", register
    return _UNKNOWN, call_type, register


def _recover_stack_string(
    instructions: list[InstructionInfo],
    before_index: int,
    raw_disp: int,
    pe: PEInfo,
) -> tuple[Optional[str], Optional[int], Optional[str]]:
    """Recover a simple single-byte XOR/ADD/SUB string-decryption loop.

    This is a static pattern evaluator, not execution: only a bounded loop
    whose source is static data and whose destination is the requested stack
    slot is evaluated.  Unknown or complex loops return ``None``.
    """
    start = max(0, before_index - 320)
    for candidate_index in range(before_index - 1, start - 1, -1):
        candidate = instructions[candidate_index]
        if candidate.mnemonic != "lea" or not candidate.mem_refs:
            continue
        ref = candidate.mem_refs[0]
        if (ref.base or "").lower() not in ("rsp", "esp"):
            continue
        if ref.displacement != raw_disp:
            continue
        ops = _split_operands(candidate.op_str)
        dest_reg = _reg_name(ops[0]) if ops else None
        if dest_reg is None:
            continue

        loop_start: Optional[int] = None
        loop_end: Optional[int] = None
        for jump_index in range(candidate_index + 1, min(len(instructions), candidate_index + 96)):
            jump = instructions[jump_index]
            if not jump.is_conditional_jump or jump.direct_target_va is None:
                continue
            target = pe.va_to_rva(jump.direct_target_va)
            if target is None or target < candidate.rva or target >= jump.rva:
                continue
            loop_start = target
            loop_end = jump.rva
            break
        if loop_start is None or loop_end is None:
            continue

        body = [
            item for item in instructions
            if loop_start <= item.rva <= loop_end
        ]
        if not body:
            continue
        # The candidate must be the buffer the loop actually writes, not a
        # later ``lea`` for a call argument that happens to use the same
        # stack displacement.
        if not any(
            item.mnemonic.startswith("mov")
            and f"[{dest_reg}]" in item.op_str.lower()
            for item in body
        ):
            continue

        source_reg: Optional[str] = None
        source_rva: Optional[int] = None
        count: Optional[int] = None
        key_value: Optional[int] = None
        key_reg: Optional[str] = None
        work_reg: Optional[str] = None
        operation: Optional[str] = None

        loop_index = next(
            (i for i, item in enumerate(instructions) if item.rva == loop_start),
            candidate_index,
        )
        setup_start = max(0, loop_index - 24)
        setup = instructions[setup_start:loop_index + 1]
        for item in setup:
            if item.mnemonic != "lea" or not item.mem_refs:
                continue
            ref2 = item.mem_refs[0]
            if (ref2.base or "").lower() not in ("rip", "eip"):
                continue
            reg2 = _reg_name(_split_operands(item.op_str)[0]) if _split_operands(item.op_str) else None
            if reg2 is None:
                continue
            target = item.rva + item.size + ref2.displacement
            # Keep the closest setup preceding the loop; an earlier loop in
            # the same function may have used a different source.
            source_reg = reg2
            source_rva = target
        for item in setup:
            ops = _split_operands(item.op_str)
            if len(ops) < 2:
                continue
            if item.mnemonic.startswith("mov") and _reg_name(ops[0]) in ("rcx", "ecx"):
                immediate = _parse_immediate(ops[1])
                if immediate is not None and 1 <= immediate <= 128:
                    count = immediate
        for item in setup:
            ops = _split_operands(item.op_str)
            if len(ops) < 2:
                continue
            if item.mnemonic.startswith("mov") and _reg_name(ops[0]) in ("rdx", "rax"):
                candidate_key_reg = ops[0].strip().lower()
                candidate_key: Optional[int] = None
                if "[" in ops[1]:
                    ref2 = item.mem_refs[0] if item.mem_refs else None
                    if ref2 is not None and (ref2.base or "").lower() in ("rip", "eip"):
                        target = item.rva + item.size + ref2.displacement
                        width = _width_from_text(ops[1], ref2) or 1
                        candidate_key = _read_int_at_rva(pe, target, width)
                else:
                    candidate_key = _parse_immediate(ops[1])
                if candidate_key is not None:
                    key_value = candidate_key
                    key_reg = candidate_key_reg

        # The loop usually reads one source byte into AL (or another small
        # register) and then combines it with the key register.
        for item in body:
            ops = _split_operands(item.op_str)
            if len(ops) < 2 or not item.mnemonic.startswith("mov"):
                continue
            if "[" not in ops[1]:
                continue
            ref2 = item.mem_refs[0] if item.mem_refs else None
            if ref2 is None:
                continue
            if source_reg and (ref2.base or "").lower() == source_reg.lower():
                work_reg = ops[0].strip().lower()
                break

        for item in body:
            mnemonic = item.mnemonic
            if mnemonic not in ("xor", "add", "sub"):
                continue
            text = item.op_str.lower()
            if key_reg is None or key_reg not in text:
                continue
            if work_reg is not None and work_reg not in text and (
                source_reg is None or f"[{source_reg}]" not in text
            ):
                continue
            operation = mnemonic
            break

        if source_rva is None or count is None or key_value is None or operation is None:
            continue
        if count <= 0 or count > 128:
            continue
        raw = _read_bytes_at_rva(pe, source_rva, count)
        if raw is None:
            continue
        try:
            if operation == "xor":
                decoded = bytes(byte ^ (key_value & 0xFF) for byte in raw)
            elif operation == "add":
                decoded = bytes((byte - (key_value & 0xFF)) & 0xFF for byte in raw)
            else:
                decoded = bytes((byte + (key_value & 0xFF)) & 0xFF for byte in raw)
        except Exception:
            continue
        decoded = decoded.split(b"\x00", 1)[0].rstrip(b" \t\r\n")
        if not decoded or not all(32 <= byte < 127 for byte in decoded):
            continue
        try:
            text = decoded.decode("ascii")
        except UnicodeDecodeError:
            continue
        if _API_NAME_RE.match(text) or "." in text:
            return text, source_rva, f"stack_{operation}_loop"
    return None, None, None


def _string_from_value(
    value: _Value,
    instructions: list[InstructionInfo],
    call_index: int,
    pe: PEInfo,
) -> tuple[Optional[str], Optional[int], Optional[str]]:
    if value.kind == "static_address" and value.value is not None:
        text = _read_ascii(pe, value.value)
        if text is not None:
            return text, value.value, "static_string"
    if value.kind == "stack_address":
        raw_disp = value.stack_disp
        if raw_disp is not None:
            text, rva, method = _recover_stack_string(
                instructions, call_index, raw_disp, pe
            )
            if text is not None:
                return text, rva, method
    if value.kind == "scalar" and value.value is not None:
        rva = _static_rva(pe, value.value)
        if rva is not None:
            text = _read_ascii(pe, rva)
            if text is not None:
                return text, rva, "static_string"
    return None, None, None


def _argument_value(
    state: _State,
    pe: PEInfo,
    is_64: bool,
    instruction_index: int,
    call_index: int,
    args,
    position: int,
) -> _Value:
    if is_64:
        register = {0: "rcx", 1: "rdx", 2: "r8", 3: "r9"}.get(position)
        if register is not None:
            value = _read_reg(state, register)
            if value.kind != "unknown":
                return value
    if args is None:
        return _UNKNOWN
    recovered = getattr(args, f"arg{position}", None)
    if recovered is None or getattr(recovered, "value", None) is None:
        return _UNKNOWN
    kind = getattr(recovered, "kind", "")
    if kind == "address":
        return _Value(kind="static_address", value=recovered.value)
    if kind == "static":
        return _Value(kind="scalar", value=recovered.value)
    if kind == "immediate" or kind == "zero" or kind == "arithmetic":
        return _Value(kind="scalar", value=recovered.value)
    return _UNKNOWN


def _api_arguments(
    ins: InstructionInfo,
    index: int,
    instructions: list[InstructionInfo],
    pe: PEInfo,
    state: _State,
    call_name: Optional[str],
) -> tuple[dict[str, Any], bool]:
    if call_name in ("RegisterHotKey", "UnregisterHotKey"):
        args = recover_hotkey_args(instructions, index, pe)
        if args is not None:
            return args.to_dict(), args.complete
    if call_name in {
        "LoadLibraryA", "LoadLibraryW", "LoadLibraryExA", "LoadLibraryExW",
        "GetModuleHandleA", "GetModuleHandleW",
        "GetProcAddress",
    }:
        recovered = recover_hotkey_args(instructions, index, pe)
        if recovered is None:
            return {}, False
        # Resolver calls do not have hotkey semantics; use neutral arg0..arg3
        # names instead of hwnd/id/modifiers/virtual-key labels.
        arguments = {
            f"arg{position}": getattr(recovered, f"arg{position}").to_dict()
            for position in range(4)
            if getattr(recovered, f"arg{position}") is not None
        }
        return arguments, recovered.complete
    return {}, False


def _handle_call(
    ins: InstructionInfo,
    index: int,
    instructions: list[InstructionInfo],
    state: _State,
    pe: PEInfo,
    analysis: ApiAnalysis,
) -> None:
    value, call_type, register = _call_target_value(ins, state, pe, analysis)
    call_name = value.name if value.kind == "api" else None
    resolved = bool(call_name)
    method = value.method or "unresolved_indirect"
    if not resolved:
        method = "unresolved_indirect" if call_type != "direct" else "unresolved_direct"

    if call_name in _RESOLVER_APIS or resolved or call_type != "direct":
        arguments, complete = _api_arguments(
            ins, index, instructions, pe, state, call_name
        )
        analysis._record(
            ApiCallRecord(
                call_rva=ins.rva,
                call_type=call_type,
                api_name=call_name,
                resolved=resolved,
                method=method,
                module=value.module,
                slot_rva=value.slot_rva,
                string_rva=value.string_rva,
                register=register,
                confidence=(
                    HIGH
                    if resolved
                    else (MEDIUM if call_type != "direct" else LOW)
                ),
                arguments=arguments,
                arguments_complete=complete,
            )
        )

    # Resolver arguments must be read before the call clobbers the volatile
    # registers.  The result of GetProcAddress depends on both the module and
    # the API-name string.
    resolver_args = None
    module_value = _UNKNOWN
    name_value = _UNKNOWN
    if call_name in _RESOLVER_APIS or call_name in _MODULE_APIS:
        resolver_args = recover_hotkey_args(instructions, index, pe)
        if call_name == "GetProcAddress":
            module_value = _argument_value(
                state, pe, pe.is_64, index, index, resolver_args, 0
            )
            name_value = _argument_value(
                state, pe, pe.is_64, index, index, resolver_args, 1
            )
        elif call_name in _MODULE_APIS:
            module_value = _argument_value(
                state, pe, pe.is_64, index, index, resolver_args, 0
            )
        elif call_name == "LdrGetProcedureAddress":
            name_value = _argument_value(
                state, pe, pe.is_64, index, index, resolver_args, 1
            )
        elif call_name == "LdrLoadDll":
            module_value = _argument_value(
                state, pe, pe.is_64, index, index, resolver_args, 2
            )

    # ---- model the return value and the call clobbers -----------------
    if pe.is_64:
        for name in _VOLATILE_X64:
            state.regs.pop(name, None)
    else:
        for name in _VOLATILE_X86:
            state.regs.pop(name, None)

    result = _UNKNOWN
    if call_name == "GetProcAddress":
        api_name, string_rva, method_name = _string_from_value(
            name_value, instructions, index, pe
        )
        if api_name is None:
            # A second path: the state may only know the name after the fact
            # due to a register copied from a static address.
            api_name, string_rva, method_name = _string_from_value(
                value, instructions, index, pe
            )
        if api_name is not None and _API_NAME_RE.match(api_name):
            result = _Value(
                kind="api",
                name=api_name,
                module=module_value.name if module_value.kind == "module" else None,
                method="getprocaddress",
                string_rva=string_rva,
                confidence=HIGH,
            )
            # Update the resolver record with the name it resolved.
            record = analysis.call_by_rva.get(ins.rva)
            if record is not None:
                record.arguments = dict(record.arguments or {})
                record.arguments["api_string"] = api_name
                record.arguments["api_string_rva"] = string_rva
                record.arguments["resolution_method"] = method_name
                record.arguments["resolution_complete"] = True
    elif call_name in _MODULE_APIS:
        module_name, string_rva, _ = _string_from_value(
            module_value, instructions, index, pe
        )
        if module_name:
            result = _Value(
                kind="module",
                name=module_name,
                string_rva=string_rva,
                confidence=HIGH,
            )
    elif call_name == "LdrGetProcedureAddress":
        # NTSTATUS LdrGetProcedureAddress(module, ANSI_STRING *name, ordinal, out)
        out_ptr = _argument_value(
            state, pe, pe.is_64, index, index, resolver_args, 3
        )
        api_name = _read_ansi_string_pointer(name_value, pe)
        if api_name and _API_NAME_RE.match(api_name):
            result = _Value(
                kind="api",
                name=api_name,
                module="ntdll.dll",
                method="ldrgetprocedureaddress",
                confidence=HIGH,
            )
            if out_ptr.kind in ("static_address", "stack_address"):
                out_ref = _ref_for_value(out_ptr)
                if out_ref is not None:
                    _write_memory(ins, out_ref, state, pe, result)
    elif call_name == "LdrLoadDll":
        module_name, _, _ = _string_from_value(
            module_value, instructions, index, pe
        )
        if module_name:
            result = _Value(kind="module", name=module_name, confidence=MEDIUM)

    if result.kind != "unknown":
        state.regs["rax"] = result
        if not pe.is_64:
            state.regs["eax"] = result


def _ref_for_value(value: _Value) -> Optional[MemRef]:
    if value.kind == "static_address" and value.value is not None:
        return MemRef(base=None, index=None, scale=1, displacement=value.value, segment=None)
    if value.kind == "stack_address" and value.value is not None:
        return MemRef(base="rsp", index=None, scale=1, displacement=value.value, segment=None)
    return None


def _read_ansi_string_pointer(value: _Value, pe: PEInfo) -> Optional[str]:
    if value.kind == "static_address" and value.value is not None:
        rva = value.value
        length = _read_int_at_rva(pe, rva, 2)
        if length is None or length > 128:
            return None
        buffer_rva = _read_int_at_rva(pe, rva + (8 if pe.is_64 else 4), 8 if pe.is_64 else 4)
        if buffer_rva is None:
            return None
        pointer = _static_rva(pe, buffer_rva)
        if pointer is None:
            return None
        return _read_ascii(pe, pointer, length + 1)
    return None


def _process_instruction(
    ins: InstructionInfo,
    index: int,
    instructions: list[InstructionInfo],
    state: _State,
    pe: PEInfo,
    analysis: ApiAnalysis,
) -> None:
    mnemonic = ins.mnemonic
    operands = _split_operands(ins.op_str)

    if mnemonic.startswith("push"):
        if mnemonic in ("pushfq", "pushfd", "pushf"):
            value = _UNKNOWN
        elif operands:
            value = _eval_operand(operands[-1], ins, state, pe, analysis)
        else:
            value = _UNKNOWN
        if state.stack_delta is None:
            return
        state.stack_delta += 8 if pe.is_64 else 4
        state.mem[("stack", -state.stack_delta)] = value
        return

    if mnemonic.startswith("pop"):
        if state.stack_delta is None:
            return
        value = state.mem.pop(("stack", -state.stack_delta), _UNKNOWN)
        state.stack_delta -= 8 if pe.is_64 else 4
        if operands:
            _write_reg(state, operands[0], value)
        return

    if mnemonic.startswith("call"):
        _handle_call(ins, index, instructions, state, pe, analysis)
        return

    if mnemonic in ("mov", "movabs", "movzx", "movsx", "movsxd") and len(operands) >= 2:
        dest, src = operands[0], operands[1]
        width = _width_from_text(src, ins.mem_refs[0] if ins.mem_refs else None)
        value = _eval_operand(src, ins, state, pe, analysis, width=width or 8)
        if _is_memory(dest):
            ref = ins.mem_refs[0] if ins.mem_refs else None
            if ref is not None:
                _write_memory(ins, ref, state, pe, value)
        else:
            _write_reg(state, dest, value)
        return

    if mnemonic == "lea" and len(operands) >= 2:
        _write_reg(state, operands[0], _eval_lea(ins, state, pe))
        return

    if mnemonic == "xchg" and len(operands) >= 2:
        left = _eval_operand(operands[0], ins, state, pe, analysis)
        right = _eval_operand(operands[1], ins, state, pe, analysis)
        _write_reg(state, operands[0], right)
        _write_reg(state, operands[1], left)
        return

    if mnemonic in ("xor", "sub") and len(operands) >= 2 and _reg_name(operands[0]) == _reg_name(operands[1]):
        _write_reg(state, operands[0], _Value(kind="scalar", value=0))
        return

    if mnemonic in ("add", "sub", "and", "or", "xor") and len(operands) >= 2:
        dest = operands[0]
        if _reg_name(dest) in ("rsp", "esp"):
            immediate = _parse_immediate(operands[1])
            if immediate is not None and state.stack_delta is not None:
                if mnemonic == "sub":
                    state.stack_delta += immediate
                elif mnemonic == "add":
                    state.stack_delta -= immediate
                else:
                    state.stack_delta = None
            else:
                state.stack_delta = None
            return
        left = _eval_operand(dest, ins, state, pe, analysis)
        right = _eval_operand(operands[1], ins, state, pe, analysis)
        _write_reg(state, dest, _scalar_operation(mnemonic, left, right))
        return

    if mnemonic in ("inc", "dec") and operands:
        left = _eval_operand(operands[0], ins, state, pe, analysis)
        if left.kind == "scalar" and left.value is not None:
            _write_reg(
                state,
                operands[0],
                _Value(kind="scalar", value=left.value + (1 if mnemonic == "inc" else -1)),
            )
        else:
            _write_reg(state, operands[0], _UNKNOWN)
        return

    if mnemonic == "leave":
        if state.stack_delta is not None:
            state.stack_delta = 0
        state.regs.pop("rbp", None)
        return


def _instruction_map(instructions: list[InstructionInfo]) -> dict[int, int]:
    return {ins.rva: index for index, ins in enumerate(instructions)}


def _run_dataflow(
    pe: PEInfo,
    instructions: list[InstructionInfo],
    analysis: ApiAnalysis,
    control_flow: Optional[ControlFlowAnalysis],
) -> None:
    index_map = _instruction_map(instructions)
    if control_flow is None or control_flow.cfg is None:
        state = _State()
        for index, ins in enumerate(instructions):
            _process_instruction(ins, index, instructions, state, pe, analysis)
        return

    cfg = control_flow.cfg
    blocks = {block.start_rva: block for block in cfg.blocks}
    if not blocks:
        state = _State()
        for index, ins in enumerate(instructions):
            _process_instruction(ins, index, instructions, state, pe, analysis)
        return

    normal_preds: dict[int, set[int]] = {start: set() for start in blocks}
    call_targets: set[int] = set()
    extra_fallthrough: dict[int, int] = {}
    for block in cfg.blocks:
        for edge in block.successors:
            if edge.target_rva is None or edge.target_rva not in blocks:
                continue
            if edge.kind in ("conditional", "fallthrough", "direct"):
                normal_preds[edge.target_rva].add(block.start_rva)
            elif edge.kind == "call":
                call_targets.add(edge.target_rva)
        # A block can be cut short when the CFG builder reaches an instruction
        # that was already decoded through another path.  Such a block has no
        # explicit successor even though it falls through.  Restore the edge
        # locally so a join is not mistaken for a single-predecessor path.
        if not block.successors and block.instructions:
            last = block.instructions[-1]
            if not (
                last.is_call
                or last.is_unconditional_jump
                or last.is_conditional_jump
                or last.is_return
                or last.mnemonic in ("int3", "hlt", "ud2")
            ):
                target = block.end_rva
                if target in blocks:
                    extra_fallthrough[block.start_rva] = target
                    normal_preds[target].add(block.start_rva)

    # A function entry is a block without an intraprocedural predecessor:
    # the PE entry point, an address-taken callback, and a called function all
    # start with unknown registers.  Caller state is never copied into a
    # callee just because the call edge exists.
    roots = {
        start for start in blocks
        if start in cfg.start_rvas or not normal_preds[start]
    } | {
        start for start in call_targets if not normal_preds[start]
    }
    if not roots:
        roots = {min(blocks)}

    states: dict[int, _State] = {start: _State() for start in roots}
    work: list[int] = sorted(roots, reverse=True)

    steps = 0
    max_steps = 20000
    while work and steps < max_steps:
        steps += 1
        start = work.pop()
        block = blocks.get(start)
        if block is None:
            continue
        state = states.get(start, _State()).clone()
        for ins in block.instructions:
            index = index_map.get(ins.rva)
            if index is None:
                continue
            _process_instruction(ins, index, instructions, state, pe, analysis)

        for edge in block.successors:
            if edge.target_rva is None:
                continue
            target = edge.target_rva
            target_block = blocks.get(target)
            if target_block is None:
                continue
            if edge.kind in ("conditional", "fallthrough", "direct"):
                merged, changed = _merge_states(states.get(target), state)
                if changed or target not in states:
                    states[target] = merged
                    work.append(target)

        fallthrough = extra_fallthrough.get(start)
        if fallthrough is not None:
            merged, changed = _merge_states(states.get(fallthrough), state)
            if changed or fallthrough not in states:
                states[fallthrough] = merged
                work.append(fallthrough)

    # Any isolated block that was not reached by the CFG still gets one
    # unknown-state pass so its API calls are visible in the inventory.
    for start in sorted(blocks):
        if start in states:
            continue
        state = _State()
        block = blocks[start]
        for ins in block.instructions:
            index = index_map.get(ins.rva)
            if index is None:
                continue
            _process_instruction(ins, index, instructions, state, pe, analysis)


def _build_findings(analysis: ApiAnalysis, pe: PEInfo) -> None:
    dynamic = analysis.dynamic_calls
    if dynamic:
        names = sorted({call.api_name for call in dynamic if call.api_name})
        first = min(dynamic, key=lambda item: item.call_rva)
        analysis.findings.append(
            Finding(
                id="API_DYNAMIC_RESOLUTION",
                title="API functions are resolved at runtime",
                description=(
                    "One or more Windows API pointers were obtained through "
                    "GetProcAddress/LdrGetProcedureAddress and their origin was "
                    "followed statically.  Dynamic resolution is common in normal "
                    "applications and is reported as context, not as proof of "
                    "modification."
                ),
                severity=INFO,
                confidence=MEDIUM,
                family="dynamic_resolution",
                module="api_tracking",
                rva=first.call_rva,
                file_offset=pe.rva_to_offset(first.call_rva),
                section=(
                    pe.entry_point_section.name
                    if pe.entry_point_section is not None
                    else None
                ),
                evidence="Dynamically resolved: " + ", ".join(names),
                details={
                    "apis": names,
                    "calls": [call.to_dict() for call in dynamic[:32]],
                },
            )
        )


def analyze_apis(
    pe: PEInfo,
    disassembler: Optional[Disassembler],
    control_flow: Optional[ControlFlowAnalysis] = None,
    *,
    code_window: int = 0x4000,
) -> ApiAnalysis:
    """Track API pointer origins in the entry-point region."""
    analysis = ApiAnalysis()
    if disassembler is None or not disassembler.available:
        analysis.notes.append("capstone unavailable; API-origin tracking skipped")
        return analysis

    instructions: list[InstructionInfo] = []
    if control_flow is not None and control_flow.cfg is not None:
        instructions = control_flow.cfg.sorted_instructions()
    if not instructions:
        section = pe.entry_point_section
        if section is None:
            analysis.notes.append("entry point is outside every section")
            return analysis
        data, start = disassembler.section_bytes(
            section, pe.entry_point, limit=code_window
        )
        instructions = disassembler.disasm(data, start, max_bytes=code_window)

    if not instructions:
        analysis.notes.append("no instructions decoded in the entry-point region")
        return analysis

    analysis.available = True
    analysis.indirect_call_count = sum(
        1 for ins in instructions if ins.is_indirect_call
    )
    _run_dataflow(pe, instructions, analysis, control_flow)
    analysis.calls.sort(key=lambda item: item.call_rva)
    _build_findings(analysis, pe)
    if not analysis.calls:
        analysis.notes.append("no API calls were identified in the decoded region")
    return analysis


# Re-exported for callers that want the same confidence vocabulary.
__all__ = [
    "ApiAnalysis",
    "ApiCallRecord",
    "analyze_apis",
    "HIGH",
    "MEDIUM",
    "LOW",
]
