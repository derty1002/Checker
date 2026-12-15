"""Recover ``RegisterHotKey`` arguments from surrounding machine code.

The detector must never execute an analysed sample.  This module therefore
performs a small, bounded symbolic evaluation over instructions that have
already been decoded by Capstone.  It understands the common ways a compiler
materialises the four ``RegisterHotKey`` arguments:

* immediate ``mov`` / ``xor`` / ``or`` / ``and`` / ``add`` / ``sub`` chains,
* intermediate registers,
* ``lea`` of RIP-relative data and loads from known static data,
* the Microsoft x64 register convention, and
* the x86 stack convention (``push`` arguments or ``mov [esp+N], ...``).

Anything that cannot be recovered with confidence is returned as unknown.  In
particular the evaluator stops at a call or branch, because a register may be
clobbered or the value may come from an unvisited predecessor.
"""

from __future__ import annotations

import re
from dataclasses import dataclass, field
from typing import Any, Optional

from .disassembler import InstructionInfo, MemRef
from .models import PEInfo, SectionInfo


WM_HOTKEY = 0x0312

MOD_ALT = 0x0001
MOD_CONTROL = 0x0002
MOD_SHIFT = 0x0004
MOD_WIN = 0x0008
MOD_NOREPEAT = 0x4000

MODIFIER_MASK = MOD_ALT | MOD_CONTROL | MOD_SHIFT | MOD_WIN | MOD_NOREPEAT

_MODIFIER_NAMES = (
    (MOD_CONTROL, "Ctrl"),
    (MOD_SHIFT, "Shift"),
    (MOD_ALT, "Alt"),
    (MOD_WIN, "Win"),
)

# A deliberately broad Virtual-Key table.  Unknown values remain explicit
# ``VK_0xNN`` names instead of being guessed.
_VK_NAMES: dict[int, str] = {
    0x01: "LeftButton",
    0x02: "RightButton",
    0x03: "Cancel",
    0x04: "MiddleButton",
    0x05: "XButton1",
    0x06: "XButton2",
    0x08: "Backspace",
    0x09: "Tab",
    0x0C: "Clear",
    0x0D: "Enter",
    0x10: "Shift",
    0x11: "Ctrl",
    0x12: "Alt",
    0x13: "Pause",
    0x14: "CapsLock",
    0x15: "Kana",
    0x17: "Junja",
    0x18: "Final",
    0x19: "Hanja",
    0x1B: "Escape",
    0x1C: "Convert",
    0x1D: "NonConvert",
    0x1E: "Accept",
    0x1F: "ModeChange",
    0x20: "Space",
    0x21: "PageUp",
    0x22: "PageDown",
    0x23: "End",
    0x24: "Home",
    0x25: "Left",
    0x26: "Up",
    0x27: "Right",
    0x28: "Down",
    0x29: "Select",
    0x2A: "Print",
    0x2B: "Execute",
    0x2C: "PrintScreen",
    0x2D: "Insert",
    0x2E: "Delete",
    0x2F: "Help",
    0x5B: "LeftWin",
    0x5C: "RightWin",
    0x5D: "Apps",
    0x5F: "Sleep",
    0x60: "Numpad0",
    0x61: "Numpad1",
    0x62: "Numpad2",
    0x63: "Numpad3",
    0x64: "Numpad4",
    0x65: "Numpad5",
    0x66: "Numpad6",
    0x67: "Numpad7",
    0x68: "Numpad8",
    0x69: "Numpad9",
    0x6A: "Multiply",
    0x6B: "Add",
    0x6C: "Separator",
    0x6D: "Subtract",
    0x6E: "Decimal",
    0x6F: "Divide",
    0x90: "NumLock",
    0x91: "ScrollLock",
    0xA0: "LeftShift",
    0xA1: "RightShift",
    0xA2: "LeftCtrl",
    0xA3: "RightCtrl",
    0xA4: "LeftAlt",
    0xA5: "RightAlt",
    0xA6: "BrowserBack",
    0xA7: "BrowserForward",
    0xA8: "BrowserRefresh",
    0xA9: "BrowserStop",
    0xAA: "BrowserSearch",
    0xAB: "BrowserFavorites",
    0xAC: "BrowserHome",
    0xAD: "VolumeMute",
    0xAE: "VolumeDown",
    0xAF: "VolumeUp",
    0xB0: "MediaNextTrack",
    0xB1: "MediaPrevTrack",
    0xB2: "MediaStop",
    0xB3: "MediaPlayPause",
    0xB4: "LaunchMail",
    0xB5: "LaunchMediaSelect",
    0xB6: "LaunchApp1",
    0xB7: "LaunchApp2",
    0xBA: "Semicolon",
    0xBB: "Plus",
    0xBC: "Comma",
    0xBD: "Minus",
    0xBE: "Period",
    0xBF: "Slash",
    0xC0: "Tilde",
    0xDB: "LeftBracket",
    0xDC: "Backslash",
    0xDD: "RightBracket",
    0xDE: "Quote",
    0xE1: "OEM1",
    0xE3: "OEM2",
    0xE4: "OEM3",
    0xE5: "OEM4",
    0xE6: "OEM5",
    0xE7: "OEM6",
    0xE9: "OEM7",
    0xEA: "OEM8",
}


def decode_vk(vk: int) -> str:
    """Return a readable Virtual-Key name or ``VK_0xNN``."""
    if vk in _VK_NAMES:
        return _VK_NAMES[vk]
    if 0x30 <= vk <= 0x39:
        return chr(vk)
    if 0x41 <= vk <= 0x5A:
        return chr(vk)
    if 0x70 <= vk <= 0x87:
        return f"F{vk - 0x6F}"
    return f"VK_0x{vk:02X}"


def modifier_names(modifiers: int) -> list[str]:
    return [name for bit, name in _MODIFIER_NAMES if modifiers & bit]


def decode_hotkey(modifiers: int, vk: int) -> str:
    """Legacy compact spelling (``Shift+R``) used by existing callers."""
    parts = modifier_names(modifiers)
    parts.append(decode_vk(vk))
    return "+".join(parts)


def format_hotkey(
    modifiers: Optional[int], vk: Optional[int], *, spaced: bool = True
) -> str:
    """Format a combination while preserving unknown components explicitly."""
    if modifiers is None:
        parts = ["Unknown"]
    else:
        parts = modifier_names(modifiers)
    if vk is None:
        parts.append("VK_0x??")
    else:
        parts.append(decode_vk(vk))
    return (" + " if spaced else "+").join(parts)


def modifier_flags(modifiers: Optional[int]) -> list[str]:
    if modifiers is None:
        return []
    return [name for name in modifier_names(modifiers) if name != "NOREPEAT"]


# ---------------------------------------------------------------------------
# Symbolic values
# ---------------------------------------------------------------------------


@dataclass
class RecoveredValue:
    value: Optional[int] = None
    kind: str = "unknown"  # immediate | zero | static | arithmetic | address | unknown
    complete: bool = False
    known_bits: int = 0
    source_rva: Optional[int] = None
    instruction: str = ""
    note: str = ""

    def to_dict(self) -> dict[str, Any]:
        return {
            "value": self.value,
            "value_hex": f"0x{self.value:X}" if self.value is not None else None,
            "kind": self.kind,
            "complete": self.complete,
            "known_bits": self.known_bits,
            "source_rva": self.source_rva,
            "source_rva_hex": (
                f"0x{self.source_rva:X}" if self.source_rva is not None else None
            ),
            "instruction": self.instruction,
            "note": self.note,
        }


def _unknown(note: str = "") -> RecoveredValue:
    return RecoveredValue(kind="unknown", note=note)


@dataclass
class RecoveredArgs:
    arg0: RecoveredValue = field(default_factory=RecoveredValue)
    arg1: RecoveredValue = field(default_factory=RecoveredValue)
    arg2: RecoveredValue = field(default_factory=RecoveredValue)
    arg3: RecoveredValue = field(default_factory=RecoveredValue)

    @property
    def known_count(self) -> int:
        return sum(1 for item in self._items() if item.value is not None)

    @property
    def complete_count(self) -> int:
        return sum(1 for item in self._items() if item.complete)

    @property
    def complete(self) -> bool:
        return self.complete_count == 4

    def _items(self) -> tuple[RecoveredValue, ...]:
        return (self.arg0, self.arg1, self.arg2, self.arg3)

    def to_dict(self) -> dict[str, Any]:
        return {
            "arg0_hwnd": self.arg0.to_dict(),
            "arg1_id": self.arg1.to_dict(),
            "arg2_modifiers": self.arg2.to_dict(),
            "arg3_virtual_key": self.arg3.to_dict(),
            "arguments_recovered": self.known_count,
            "arguments_complete": self.complete_count,
            "arguments_total": 4,
        }


@dataclass(frozen=True)
class _RegInfo:
    canonical: str
    bits: int
    shift: int = 0


_REGISTER_ALIASES: dict[str, _RegInfo] = {}

_TRADITIONAL_REGS = {
    "rax": ("rax", "eax", "ax", "al", "ah"),
    "rbx": ("rbx", "ebx", "bx", "bl", "bh"),
    "rcx": ("rcx", "ecx", "cx", "cl", "ch"),
    "rdx": ("rdx", "edx", "dx", "dl", "dh"),
    "rsi": ("rsi", "esi", "si", "sil", None),
    "rdi": ("rdi", "edi", "di", "dil", None),
    "rbp": ("rbp", "ebp", "bp", "bpl", None),
    "rsp": ("rsp", "esp", "sp", "spl", None),
}
for _canonical, _names in _TRADITIONAL_REGS.items():
    for _index, _name in enumerate(_names):
        if _name is None:
            continue
        _bits = (64, 32, 16, 8, 8)[_index]
        _shift = 8 if _index == 4 else 0
        _REGISTER_ALIASES[_name] = _RegInfo(_canonical, _bits, _shift)

for _number in range(8, 16):
    _base = f"r{_number}"
    for _suffix, _bits in (("", 64), ("d", 32), ("w", 16), ("b", 8)):
        _REGISTER_ALIASES[_base + _suffix] = _RegInfo(_base, _bits, 0)

# EIP/RIP are not argument registers, but are useful for memory operands.
_REGISTER_ALIASES["eip"] = _RegInfo("rip", 32, 0)
_REGISTER_ALIASES["rip"] = _RegInfo("rip", 64, 0)


def _reg_info(name: str) -> Optional[_RegInfo]:
    return _REGISTER_ALIASES.get(name.strip().lower())


def _split_operands(text: str) -> list[str]:
    """Split an x86 operand string on commas outside brackets."""
    result: list[str] = []
    depth = 0
    current: list[str] = []
    for char in text:
        if char == "[":
            depth += 1
        elif char == "]":
            depth = max(0, depth - 1)
        if char == "," and depth == 0:
            result.append("".join(current).strip())
            current = []
        else:
            current.append(char)
    if current:
        result.append("".join(current).strip())
    return result


def _parse_immediate(text: str) -> Optional[int]:
    text = text.strip()
    if not text:
        return None
    try:
        return int(text, 0)
    except ValueError:
        return None


def _width_from_text(text: str, ref: Optional[MemRef]) -> int:
    if ref is not None and ref.size:
        return ref.size
    lowered = text.lower()
    for prefix, width in (
        ("qword", 8), ("dword", 4), ("word", 2), ("byte", 1),
    ):
        if prefix in lowered:
            return width
    return 0


def _read_int_at_rva(pe: PEInfo, rva: int, width: int) -> Optional[int]:
    if width not in (1, 2, 4, 8):
        return None
    section = pe.section_by_rva(rva)
    if section is None:
        return None
    offset = section.rva_to_offset(rva)
    if offset is None:
        return None
    start = offset - section.pointer_to_raw_data
    data = section.data
    if start < 0 or start + width > len(data):
        return None
    raw = bytes(data[start:start + width])
    return int.from_bytes(raw, "little")


def _read_ascii_at_rva(pe: PEInfo, rva: int, limit: int = 96) -> Optional[str]:
    section = pe.section_by_rva(rva)
    if section is None:
        return None
    offset = section.rva_to_offset(rva)
    if offset is None:
        return None
    start = offset - section.pointer_to_raw_data
    data = section.data
    if start < 0 or start >= len(data):
        return None
    raw = bytes(data[start:start + limit])
    end = raw.find(b"\x00")
    if end >= 0:
        raw = raw[:end]
    try:
        text = raw.decode("ascii")
    except UnicodeDecodeError:
        return None
    if not text or not all(32 <= ord(char) < 127 for char in text):
        return None
    return text


def _mem_target_rva(
    ins: InstructionInfo,
    ref: MemRef,
    index: int,
    instructions: list[InstructionInfo],
    pe: PEInfo,
    depth: int,
) -> Optional[int]:
    """Return the RVA referenced by a memory operand, when statically known."""
    base = (ref.base or "").lower()
    if base in ("rip", "eip"):
        return ins.rva + ins.size + ref.displacement
    if not base and not ref.index:
        displacement = ref.displacement
        if displacement >= pe.image_base:
            return displacement - pe.image_base
        if displacement >= 0:
            return displacement
        return None
    if base in ("rsp", "esp", "rbp", "ebp"):
        return None
    info = _reg_info(base)
    if info is None:
        return None
    base_value = _resolve_reg(base, index, instructions, pe, depth + 1)
    if base_value.value is None:
        return None
    if base_value.kind == "address":
        return base_value.value + ref.displacement
    if base_value.kind in ("immediate", "static", "arithmetic", "zero"):
        return base_value.value + ref.displacement
    return None


def _make_immediate(value: int, ins: InstructionInfo, bits: int) -> RecoveredValue:
    # A 32-bit write zero-extends on x64.  Eight/sixteen-bit writes leave the
    # remaining argument bits unknown.
    known_bits = bits if bits in (32, 64) else bits
    return RecoveredValue(
        value=value,
        kind="immediate",
        complete=known_bits >= 32,
        known_bits=known_bits,
        source_rva=ins.rva,
        instruction=ins.text(),
        note="" if known_bits >= 32 else f"{bits}-bit immediate only",
    )


def _make_zero(ins: InstructionInfo, bits: int) -> RecoveredValue:
    return RecoveredValue(
        value=0,
        kind="zero",
        complete=True,
        known_bits=max(32, bits),
        source_rva=ins.rva,
        instruction=ins.text(),
    )


def _make_static(value: int, width: int, ins: InstructionInfo, target: int) -> RecoveredValue:
    return RecoveredValue(
        value=value,
        kind="static",
        complete=width >= 4,
        known_bits=width * 8,
        source_rva=ins.rva,
        instruction=ins.text(),
        note=f"read {width} byte(s) from RVA 0x{target:X}",
    )


def _eval_operand(
    text: str,
    ins: InstructionInfo,
    index: int,
    instructions: list[InstructionInfo],
    pe: PEInfo,
    depth: int,
) -> RecoveredValue:
    text = text.strip()
    if not text:
        return _unknown("empty operand")
    if "[" in text:
        ref = ins.mem_refs[0] if ins.mem_refs else None
        if ref is None:
            return _unknown("memory operand without reference")
        target = _mem_target_rva(ins, ref, index, instructions, pe, depth)
        if target is None:
            return _unknown("memory address is not statically known")
        width = _width_from_text(text, ref)
        value = _read_int_at_rva(pe, target, width)
        if value is None:
            return _unknown(f"static data at RVA 0x{target:X} is unavailable")
        return _make_static(value, width, ins, target)
    immediate = _parse_immediate(text)
    if immediate is not None:
        return _make_immediate(immediate, ins, 64)
    info = _reg_info(text)
    if info is not None:
        return _resolve_reg(text, index, instructions, pe, depth + 1)
    return _unknown(f"unsupported operand: {text}")


def _block_start(instructions: list[InstructionInfo], before_index: int) -> int:
    """Start of the straight-line block ending before ``before_index``."""
    for index in range(before_index - 1, -1, -1):
        ins = instructions[index]
        if (
            ins.is_call
            or ins.is_jump
            or ins.is_return
            or ins.mnemonic in ("int3", "hlt", "ud2")
        ):
            return index + 1
    return 0


def _writes_reg(ins: InstructionInfo, canonical: str) -> bool:
    if ins.is_call:
        # Calls implicitly define RAX/EAX (and other volatile registers), but
        # only RAX is useful when tracing a returned API pointer.
        return canonical == "rax"
    operands = _split_operands(ins.op_str)
    if not operands:
        return False
    dest = _reg_info(operands[0])
    if dest is None or dest.canonical != canonical:
        return False
    return ins.mnemonic in {
        "mov", "movzx", "movsx", "movsxd", "lea", "xor", "sub", "or",
        "and", "add", "adc", "sbb", "inc", "dec", "pop", "xchg",
    }


def _find_definition(
    canonical: str,
    before_index: int,
    instructions: list[InstructionInfo],
) -> Optional[int]:
    start = _block_start(instructions, before_index)
    for index in range(before_index - 1, start - 1, -1):
        ins = instructions[index]
        if ins.is_call:
            # The value may be the call result in RAX; otherwise a call
            # clobbers volatile argument registers.
            if canonical == "rax":
                return index
            return None
        if ins.is_jump or ins.is_return or ins.mnemonic in ("int3", "hlt", "ud2"):
            return None
        if _writes_reg(ins, canonical):
            return index
    return None


def _resolve_reg(
    reg: str,
    before_index: int,
    instructions: list[InstructionInfo],
    pe: PEInfo,
    depth: int = 0,
) -> RecoveredValue:
    if depth > 10:
        return _unknown("register evaluation limit reached")
    info = _reg_info(reg)
    if info is None:
        return _unknown(f"unknown register: {reg}")
    definition = _find_definition(info.canonical, before_index, instructions)
    if definition is None:
        return _unknown(f"{info.canonical} has no definition in this block")
    ins = instructions[definition]
    if ins.is_call:
        return RecoveredValue(
            value=None,
            kind="unknown",
            complete=False,
            source_rva=ins.rva,
            instruction=ins.text(),
            note="value is a call result; API identity is resolved separately",
        )
    return _eval_definition(info, ins, definition, instructions, pe, depth + 1)


def _eval_definition(
    dest_info: _RegInfo,
    ins: InstructionInfo,
    index: int,
    instructions: list[InstructionInfo],
    pe: PEInfo,
    depth: int,
) -> RecoveredValue:
    mnemonic = ins.mnemonic
    operands = _split_operands(ins.op_str)
    if len(operands) < 2:
        return _unknown(f"unsupported {ins.text()}")

    dest, src = operands[0], operands[1]
    dest_reg = _reg_info(dest)
    if dest_reg is None:
        return _unknown(f"unsupported destination: {dest}")
    bits = dest_reg.bits

    if mnemonic in ("xor", "sub") and _same_reg(dest, src):
        return _make_zero(ins, bits)

    if mnemonic in ("mov", "movsxd"):
        value = _eval_operand(src, ins, index, instructions, pe, depth + 1)
        if value.value is None:
            return value
        if value.kind == "address":
            return value
        complete = value.complete and bits >= 32
        known_bits = min(bits, value.known_bits) if value.known_bits else bits
        if bits < 32:
            complete = False
            known_bits = min(known_bits, bits)
        return RecoveredValue(
            value=value.value & ((1 << bits) - 1),
            kind=value.kind,
            complete=complete,
            known_bits=known_bits,
            source_rva=ins.rva,
            instruction=ins.text(),
            note=value.note,
        )

    if mnemonic in ("movzx", "movsx"):
        value = _eval_operand(src, ins, index, instructions, pe, depth + 1)
        if value.value is None:
            return value
        if mnemonic == "movsx":
            src_info = _reg_info(src)
            source_bits = src_info.bits if src_info else value.known_bits or 8
            sign_bit = 1 << (source_bits - 1)
            raw = value.value & ((1 << source_bits) - 1)
            if raw & sign_bit:
                raw -= 1 << source_bits
            result = raw & ((1 << bits) - 1)
        else:
            result = value.value & ((1 << bits) - 1)
        return RecoveredValue(
            value=result,
            kind="arithmetic",
            complete=bits >= 32,
            known_bits=bits,
            source_rva=ins.rva,
            instruction=ins.text(),
            note=value.note,
        )

    if mnemonic == "lea":
        if "[" not in src or not ins.mem_refs:
            return _unknown("lea without a memory operand")
        ref = ins.mem_refs[0]
        base = (ref.base or "").lower()
        index_reg = (ref.index or "").lower()
        if base in ("rip", "eip") or (not base and not index_reg):
            target = _mem_target_rva(ins, ref, index, instructions, pe, depth + 1)
            if target is None:
                return _unknown("lea target is not statically known")
            return RecoveredValue(
                value=target,
                kind="address",
                complete=False,
                known_bits=64 if pe.is_64 else 32,
                source_rva=ins.rva,
                instruction=ins.text(),
                note="address of static data, not an integer argument",
            )

        base_value = (
            _resolve_reg(base, index, instructions, pe, depth + 1)
            if base
            else RecoveredValue(value=0, kind="zero", complete=True, known_bits=32)
        )
        index_value = (
            _resolve_reg(index_reg, index, instructions, pe, depth + 1)
            if index_reg
            else RecoveredValue(value=0, kind="zero", complete=True, known_bits=32)
        )
        if base_value.value is None or index_value.value is None:
            return _unknown("lea base/index is not statically known")
        total = (
            base_value.value
            + index_value.value * (ref.scale or 1)
            + ref.displacement
        )
        mask = (1 << bits) - 1
        address_like = base_value.kind == "address" or index_value.kind == "address"
        return RecoveredValue(
            value=total & mask,
            kind="address" if address_like else "arithmetic",
            complete=(
                not address_like
                and bits >= 32
                and base_value.complete
                and index_value.complete
            ),
            known_bits=min(
                bits,
                base_value.known_bits or bits,
                index_value.known_bits or bits,
            ),
            source_rva=ins.rva,
            instruction=ins.text(),
            note=(
                "effective address, not an integer argument"
                if address_like
                else ""
            ),
        )

    if mnemonic in ("or", "and", "xor", "add", "sub", "adc", "sbb"):
        if mnemonic in ("adc", "sbb"):
            # The carry flag is not tracked by this bounded evaluator.  Do not
            # present a value that may be off by one as confirmed.
            return _unknown("carry flag of adc/sbb is not statically known")
        left = _resolve_reg(dest, index, instructions, pe, depth + 1)
        right = _eval_operand(src, ins, index, instructions, pe, depth + 1)
        if left.value is None or right.value is None:
            return _unknown(f"operand of {ins.text()} is unknown")
        if not left.complete:
            return RecoveredValue(
                value=None,
                kind="unknown",
                complete=False,
                source_rva=ins.rva,
                instruction=ins.text(),
                note="destination had incomplete bits",
            )
        mask = (1 << bits) - 1
        left_value = left.value & mask
        right_value = right.value & mask
        if mnemonic == "or":
            result = left_value | right_value
        elif mnemonic == "and":
            result = left_value & right_value
        elif mnemonic == "xor":
            result = left_value ^ right_value
        elif mnemonic == "add":
            result = left_value + right_value
        else:  # sub
            result = left_value - right_value
        return RecoveredValue(
            value=result & mask,
            kind="arithmetic",
            complete=bits >= 32,
            known_bits=min(bits, left.known_bits, right.known_bits) or bits,
            source_rva=ins.rva,
            instruction=ins.text(),
            note=left.note or right.note,
        )

    if mnemonic in ("inc", "dec"):
        left = _resolve_reg(dest, index, instructions, pe, depth + 1)
        if left.value is None or not left.complete:
            return _unknown(f"operand of {ins.text()} is unknown")
        mask = (1 << bits) - 1
        result = left.value + (1 if mnemonic == "inc" else -1)
        return RecoveredValue(
            value=result & mask,
            kind="arithmetic",
            complete=bits >= 32,
            known_bits=left.known_bits,
            source_rva=ins.rva,
            instruction=ins.text(),
        )

    if mnemonic == "pop":
        return _unknown("value comes from the stack via pop")

    return _unknown(f"unsupported definition: {ins.text()}")


def _same_reg(left: str, right: str) -> bool:
    a = _reg_info(left)
    b = _reg_info(right)
    return bool(a and b and a.canonical == b.canonical)


# ---------------------------------------------------------------------------
# x64 and x86 argument recovery
# ---------------------------------------------------------------------------


def recover_x64_args(
    instructions: list[InstructionInfo],
    call_index: int,
    pe: PEInfo,
) -> RecoveredArgs:
    return RecoveredArgs(
        arg0=_resolve_reg("rcx", call_index, instructions, pe),
        arg1=_resolve_reg("rdx", call_index, instructions, pe),
        arg2=_resolve_reg("r8", call_index, instructions, pe),
        arg3=_resolve_reg("r9", call_index, instructions, pe),
    )


def _stack_arg_from_slots(
    slots: dict[int, RecoveredValue], offset: int
) -> RecoveredValue:
    return slots.get(offset, _unknown(f"stack slot [esp+0x{offset:X}] is unknown"))


def recover_x86_args(
    instructions: list[InstructionInfo],
    call_index: int,
    pe: PEInfo,
) -> RecoveredArgs:
    """Recover cdecl/stdcall arguments pushed or stored before the call."""
    start = _block_start(instructions, call_index)
    pushed: list[RecoveredValue] = []
    slots: dict[int, RecoveredValue] = {}

    for index in range(start, call_index):
        ins = instructions[index]
        mnemonic = ins.mnemonic
        operands = _split_operands(ins.op_str)

        if mnemonic.startswith("push"):
            if mnemonic in ("pushad", "pushfd", "pushf"):
                continue
            if not operands:
                continue
            value = _eval_operand(
                operands[0], ins, index, instructions, pe, 0
            )
            pushed.append(value)
            continue

        if mnemonic.startswith("pop"):
            if pushed:
                value = pushed.pop()
                if operands:
                    # A pop into a register is not needed for the argument
                    # slots, but keeping the value makes later push chains work.
                    pass
            continue

        if mnemonic in ("sub", "add") and len(operands) >= 2:
            dest = _reg_info(operands[0])
            if dest and dest.canonical == "rsp":
                # Explicit stack-slot addressing below is relative to the
                # current ESP, so no adjustment is needed here.
                continue

        if mnemonic.startswith("mov") and len(operands) >= 2:
            if "[" in operands[0]:
                ref = ins.mem_refs[0] if ins.mem_refs else None
                if ref and (ref.base or "").lower() in ("esp", "sp"):
                    value = _eval_operand(
                        operands[1], ins, index, instructions, pe, 0
                    )
                    slots[ref.displacement] = value
                continue

    # Explicit stores into the outgoing argument area are the most precise
    # representation; otherwise use the last four pushes.
    if any(offset in slots for offset in (0, 4, 8, 12)):
        return RecoveredArgs(
            arg0=_stack_arg_from_slots(slots, 0),
            arg1=_stack_arg_from_slots(slots, 4),
            arg2=_stack_arg_from_slots(slots, 8),
            arg3=_stack_arg_from_slots(slots, 12),
        )

    if len(pushed) >= 4:
        return RecoveredArgs(
            arg0=pushed[-1],
            arg1=pushed[-2],
            arg2=pushed[-3],
            arg3=pushed[-4],
        )

    return RecoveredArgs(
        arg0=pushed[-1] if len(pushed) >= 1 else _unknown("no stack argument"),
        arg1=pushed[-2] if len(pushed) >= 2 else _unknown("no stack argument"),
        arg2=pushed[-3] if len(pushed) >= 3 else _unknown("no stack argument"),
        arg3=pushed[-4] if len(pushed) >= 4 else _unknown("no stack argument"),
    )


def recover_hotkey_args(
    instructions: list[InstructionInfo],
    call_index: int,
    pe: PEInfo,
) -> RecoveredArgs:
    if pe.is_64:
        return recover_x64_args(instructions, call_index, pe)
    return recover_x86_args(instructions, call_index, pe)


# ---------------------------------------------------------------------------
# API identity / source
# ---------------------------------------------------------------------------


@dataclass
class ApiReference:
    name: str = "RegisterHotKey"
    source: str = "unknown"  # import | dynamic_export | dynamic_export_unresolved | heuristic
    resolved: bool = False
    slot_rva: Optional[int] = None
    string_rva: Optional[int] = None
    details: dict[str, Any] = field(default_factory=dict)

    def to_dict(self) -> dict[str, Any]:
        return {
            "name": self.name,
            "source": self.source,
            "resolved": self.resolved,
            "method": self.details.get("method"),
            "api_string": self.details.get("api_string"),
            "slot_rva": self.slot_rva,
            "slot_rva_hex": (
                f"0x{self.slot_rva:X}" if self.slot_rva is not None else None
            ),
            "string_rva": self.string_rva,
            "string_rva_hex": (
                f"0x{self.string_rva:X}" if self.string_rva is not None else None
            ),
            "details": self.details,
        }


def _call_target_rva(
    ins: InstructionInfo,
    call_index: int,
    instructions: list[InstructionInfo],
    pe: PEInfo,
) -> Optional[int]:
    if ins.direct_target_va is not None:
        return pe.va_to_rva(ins.direct_target_va)
    for ref in ins.mem_refs:
        target = _mem_target_rva(ins, ref, call_index, instructions, pe, 0)
        if target is not None:
            return target
    return None


def _find_slot_store(
    instructions: list[InstructionInfo],
    slot_rva: int,
    before_index: int,
    pe: PEInfo,
) -> Optional[tuple[int, str]]:
    for index in range(before_index - 1, -1, -1):
        ins = instructions[index]
        if not ins.mnemonic.startswith("mov") or len(_split_operands(ins.op_str)) < 2:
            continue
        operands = _split_operands(ins.op_str)
        if "[" not in operands[0]:
            continue
        ref = ins.mem_refs[0] if ins.mem_refs else None
        if ref is None:
            continue
        target = _mem_target_rva(ins, ref, index, instructions, pe, 0)
        if target == slot_rva:
            return index, operands[1]
    return None


def _api_string_for_call(
    instructions: list[InstructionInfo],
    call_index: int,
    pe: PEInfo,
) -> tuple[Optional[str], Optional[int]]:
    """Read the API-name argument of a GetProcAddress-style call."""
    if pe.is_64:
        value = _resolve_reg("rdx", call_index, instructions, pe)
    else:
        args = recover_x86_args(instructions, call_index, pe)
        value = args.arg1
    if value.value is None or value.kind != "address":
        # A small fallback for common compilers that use a direct immediate
        # address rather than LEA.
        for index in range(call_index - 1, max(-1, call_index - 16), -1):
            ins = instructions[index]
            operands = _split_operands(ins.op_str)
            if not operands or "[" not in operands[-1]:
                continue
            ref = ins.mem_refs[0] if ins.mem_refs else None
            if ref is None:
                continue
            target = _mem_target_rva(ins, ref, index, instructions, pe, 0)
            if target is None:
                continue
            text = _read_ascii_at_rva(pe, target)
            if text:
                return text, target
        return None, None
    text = _read_ascii_at_rva(pe, value.value)
    return text, value.value


def _trace_slot_to_api(
    instructions: list[InstructionInfo],
    slot_rva: int,
    call_index: int,
    pe: PEInfo,
) -> Optional[tuple[str, int]]:
    store = _find_slot_store(instructions, slot_rva, call_index, pe)
    if store is None:
        return None
    store_index, source = store
    source_info = _reg_info(source)
    if source_info is None:
        return None

    # The common loader pattern is: call GetProcAddress -> mov [slot], rax.
    # Find the call immediately preceding the store (or the nearest one that
    # defines RAX), then inspect its second argument.
    for index in range(store_index - 1, max(-1, store_index - 24), -1):
        ins = instructions[index]
        if ins.is_call:
            if source_info.canonical not in ("rax", "eax"):
                break
            text, string_rva = _api_string_for_call(instructions, index, pe)
            if text == "RegisterHotKey" and string_rva is not None:
                return text, string_rva
            break

    # Another common form stores a pointer loaded from an IAT-like slot:
    # mov rax, [rip+slot2] ; mov [slot], rax
    definition = _find_definition(source_info.canonical, store_index, instructions)
    if definition is not None:
        ins = instructions[definition]
        operands = _split_operands(ins.op_str)
        if ins.mnemonic.startswith("mov") and len(operands) >= 2 and "[" in operands[1]:
            ref = ins.mem_refs[0] if ins.mem_refs else None
            if ref is not None:
                target = _mem_target_rva(ins, ref, definition, instructions, pe, 0)
                if target is not None and target != slot_rva:
                    nested = _trace_slot_to_api(instructions, target, definition, pe)
                    if nested is not None:
                        return nested
    return None


def identify_register_hotkey_call(
    ins: InstructionInfo,
    call_index: int,
    instructions: list[InstructionInfo],
    pe: PEInfo,
    *,
    dynamic_api_names: Optional[set[str]] = None,
    loader_export_parse: bool = False,
) -> ApiReference:
    """Resolve which API a call targets, when possible.

    The result distinguishes a static IAT import, a dynamically resolved export
    (including the GetProcAddress slot pattern), and a conservative heuristic.
    """
    dynamic_api_names = dynamic_api_names or set()
    target = _call_target_rva(ins, call_index, instructions, pe)

    iat = pe.import_iat_rvas()
    if target is not None:
        entry = iat.get(target)
        if entry is not None:
            name = entry.name or ""
            if name == "RegisterHotKey":
                return ApiReference(
                    source="import",
                    resolved=True,
                    slot_rva=target,
                    details={
                        "method": "static_import_iat",
                        "module": entry.dll,
                        "ordinal": entry.ordinal,
                    },
                )

        traced = _trace_slot_to_api(instructions, target, call_index, pe)
        if traced is not None:
            name, string_rva = traced
            if name == "RegisterHotKey":
                return ApiReference(
                    source="dynamic_export",
                    resolved=True,
                    slot_rva=target,
                    string_rva=string_rva,
                    details={
                        "method": "getprocaddress_slot",
                        "api_string": name,
                    },
                )

    if "RegisterHotKey" in dynamic_api_names:
        return ApiReference(
            source="dynamic_export_unresolved",
            resolved=False,
            slot_rva=target,
            details={
                "method": "dynamic_api_name",
                "loader_export_parse": loader_export_parse,
            },
        )

    return ApiReference(source="heuristic", resolved=False, slot_rva=target)


def plausible_hotkey_shape(args: RecoveredArgs, api: ApiReference) -> bool:
    """Conservative shape check; partial arguments are allowed."""
    arg0 = args.arg0.value
    arg1 = args.arg1.value
    arg2 = args.arg2.value
    arg3 = args.arg3.value

    if arg0 is not None and arg0 != 0:
        # RegisterHotKey also accepts a window handle; without API identity a
        # non-null hWnd is too weak to use as a heuristic.
        if api.source not in ("import", "dynamic_export"):
            return False
    if arg1 is not None and not (1 <= arg1 <= 0xFFFF):
        return False
    if arg2 is not None and (arg2 & ~MODIFIER_MASK):
        return False
    if arg3 is not None and not (1 <= arg3 <= 0xFF):
        return False

    if api.source in ("import", "dynamic_export"):
        return True

    if api.source == "dynamic_export_unresolved":
        return arg0 == 0 and arg1 is not None and (arg2 is not None or arg3 is not None)

    # Heuristic calls need the strongest shape and are only reported when the
    # caller also has a WM_HOTKEY path.
    return (
        arg0 == 0
        and arg1 is not None
        and (arg2 is not None or arg3 is not None)
    )


def confidence_for(
    args: RecoveredArgs,
    api: ApiReference,
    *,
    wm_hotkey_linked: bool,
    message_loop: bool,
    handler_thread_create: bool,
) -> str:
    modifiers_ok = args.arg2.value is not None and args.arg2.complete
    vk_ok = args.arg3.value is not None and args.arg3.complete
    api_confirmed = api.source in ("import", "dynamic_export")
    if api.source == "dynamic_export_unresolved" and api.resolved:
        api_confirmed = True

    if modifiers_ok and vk_ok and api_confirmed and wm_hotkey_linked:
        if message_loop or handler_thread_create:
            return "HIGH"
        return "MEDIUM"
    if modifiers_ok and vk_ok and api_confirmed:
        return "MEDIUM"
    return "LOW"


def build_hotkey_info(
    args: RecoveredArgs,
    api: ApiReference,
    *,
    call_rva: Optional[int],
    wm_hotkey_linked: bool,
    wm_hotkey_rva: Optional[int],
    message_loop: bool,
    handler_thread_create: bool,
    handler_address: Optional[int],
) -> Any:
    """Create a :class:`HotkeyInfo` without importing the analyser module."""
    from .models import HotkeyInfo

    modifiers_ok = args.arg2.value is not None and args.arg2.complete
    vk_ok = args.arg3.value is not None and args.arg3.complete
    modifiers = args.arg2.value if modifiers_ok else None
    vk = args.arg3.value if vk_ok else None
    combination = format_hotkey(modifiers, vk)
    legacy_name = (
        decode_hotkey(modifiers, vk) if modifiers is not None and vk is not None else None
    )
    confidence = confidence_for(
        args,
        api,
        wm_hotkey_linked=wm_hotkey_linked,
        message_loop=message_loop,
        handler_thread_create=handler_thread_create,
    )
    notes: list[str] = []
    if not modifiers_ok:
        notes.append("modifiers could not be fully recovered")
    if not vk_ok:
        notes.append("virtual key could not be fully recovered")
    if not api.resolved:
        notes.append("API pointer identity is not fully resolved")
    if not wm_hotkey_linked:
        notes.append("WM_HOTKEY handling was not linked to this call")
    if args.arg2.value is not None and args.arg2.value & MOD_NOREPEAT:
        notes.append("MOD_NOREPEAT is set and is omitted from the combination")

    return HotkeyInfo(
        combination=combination,
        confidence=confidence,
        call_rva=call_rva,
        hotkey_name=legacy_name,
        modifiers=modifiers,
        virtual_key=vk,
        hotkey_id=args.arg1.value if args.arg1.complete else None,
        api=api.name,
        api_source=api.source,
        api_resolution=api.to_dict(),
        arguments_complete=args.complete,
        arguments_recovered=args.known_count,
        arguments_total=4,
        modifiers_known=modifiers_ok,
        virtual_key_known=vk_ok,
        hotkey_id_known=args.arg1.value is not None and args.arg1.complete,
        hwnd_known=args.arg0.value is not None and args.arg0.complete,
        wm_hotkey_linked=wm_hotkey_linked,
        wm_hotkey_rva=wm_hotkey_rva,
        message_loop=message_loop,
        handler_thread_create=handler_thread_create,
        handler_address=handler_address,
        argument_sources=args.to_dict(),
        notes=notes,
    )


def is_legacy_strict_call(args: RecoveredArgs) -> bool:
    """Preserve the original scoring gate for the primary hotkey.

    The old analyser only counted immediate/zero operands.  Reporting can use
    static-data and arithmetic recovery, but scoring must not silently change.
    """
    values = (args.arg0, args.arg1, args.arg2, args.arg3)
    if any(item.value is None or not item.complete for item in values):
        return False
    if any(item.kind not in ("immediate", "zero") for item in values):
        return False
    arg0, arg1, arg2, arg3 = (item.value for item in values)
    return (
        arg0 == 0
        and 1 <= arg1 <= 0xFFFF
        and not (arg2 & ~MODIFIER_MASK)
        and arg2 != 0
        and 1 <= arg3 <= 0xFF
    )
