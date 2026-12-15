"""Small helpers shared by the loader and hotkey analysers."""

from __future__ import annotations

import struct
from dataclasses import dataclass, field
from typing import Optional

from .disassembler import InstructionInfo, MemRef
from .models import PEInfo, SectionInfo


# Windows API argument registers (Microsoft x64 calling convention).
_ARG_REGS = {
    "rcx": "arg0", "ecx": "arg0", "cx": "arg0", "cl": "arg0",
    "rdx": "arg1", "edx": "arg1", "dx": "arg1", "dl": "arg1",
    "r8": "arg2", "r8d": "arg2", "r8w": "arg2", "r8b": "arg2",
    "r9": "arg3", "r9d": "arg3", "r9w": "arg3", "r9b": "arg3",
}


@dataclass
class ArgValue:
    kind: str  # imm | mem | reg | address | unknown
    value: Optional[int] = None
    memory: Optional[MemRef] = None
    register: Optional[str] = None
    text: str = ""

    def to_dict(self) -> dict:
        return {
            "kind": self.kind,
            "value": self.value,
            "memory": self.memory.to_dict() if self.memory else None,
            "register": self.register,
            "text": self.text,
        }


@dataclass
class CallArgs:
    arg0: Optional[ArgValue] = None
    arg1: Optional[ArgValue] = None
    arg2: Optional[ArgValue] = None
    arg3: Optional[ArgValue] = None
    stack20: Optional[ArgValue] = None
    stack28: Optional[ArgValue] = None
    complete: bool = False

    def to_dict(self) -> dict:
        return {
            "arg0": self.arg0.to_dict() if self.arg0 else None,
            "arg1": self.arg1.to_dict() if self.arg1 else None,
            "arg2": self.arg2.to_dict() if self.arg2 else None,
            "arg3": self.arg3.to_dict() if self.arg3 else None,
            "stack20": self.stack20.to_dict() if self.stack20 else None,
            "stack28": self.stack28.to_dict() if self.stack28 else None,
            "complete": self.complete,
        }


def _split_operands(op_str: str) -> list[str]:
    return [part.strip() for part in op_str.split(",")]


def _parse_immediate(text: str) -> Optional[int]:
    text = text.strip()
    try:
        if text.startswith("-"):
            return int(text, 0) & 0xFFFFFFFFFFFFFFFF
        return int(text, 0)
    except ValueError:
        return None


def _reg_key(reg: str) -> Optional[str]:
    return _ARG_REGS.get(reg.lower())


def rip_target(ins: InstructionInfo, ref: MemRef) -> Optional[int]:
    """Return the RVA referenced by a RIP-relative operand."""
    if ref.base and ref.base.lower() in ("rip", "eip"):
        return ins.rva + ins.size + ref.displacement
    return None


def snapshot_call_args(
    instructions: list[InstructionInfo], call_index: int, window: int = 16
) -> CallArgs:
    """Reconstruct the most recent argument setup before a call.

    The CFG instructions are sorted by RVA, which matches execution order for
    the straight-line blocks that set up Windows API calls.  Reconstruction
    stops at a previous call or a control-flow transfer.
    """
    args = CallArgs()
    start = max(0, call_index - window)
    # Walk backwards so the *closest* assignment wins.
    for index in range(call_index - 1, start - 1, -1):
        ins = instructions[index]
        mnemonic = ins.mnemonic
        if mnemonic.startswith("call"):
            break
        if mnemonic.startswith("j") or mnemonic.startswith("ret"):
            break

        operands = _split_operands(ins.op_str)
        if not operands:
            continue
        dest = operands[0].lower()

        # xor reg, reg  -> zero
        if mnemonic == "xor" and len(operands) == 2 and operands[0].lower() == operands[1].lower():
            key = _reg_key(dest)
            if key:
                _assign(args, key, ArgValue(kind="imm", value=0, text=ins.text()))
            continue

        # sub reg, reg -> zero
        if mnemonic == "sub" and len(operands) == 2 and operands[0].lower() == operands[1].lower():
            key = _reg_key(dest)
            if key:
                _assign(args, key, ArgValue(kind="imm", value=0, text=ins.text()))
            continue

        # mov/lea reg, <src>
        if mnemonic in ("mov", "lea") and len(operands) >= 2:
            key = _reg_key(dest)
            if key is None:
                # Stack arguments passed at [rsp+0x20]/[rsp+0x28].
                if dest.startswith("[rsp") or dest.startswith("[esp"):
                    slot = _stack_slot(dest)
                    if slot in ("20", "28"):
                        imm = _parse_immediate(operands[1])
                        value = ArgValue(
                            kind="imm" if imm is not None else "unknown",
                            value=imm,
                            text=ins.text(),
                        )
                        if slot == "20":
                            args.stack20 = value
                        else:
                            args.stack28 = value
                continue

            src = operands[1]
            if mnemonic == "lea":
                ref = ins.mem_refs[0] if ins.mem_refs else None
                target = rip_target(ins, ref) if ref else None
                _assign(
                    args,
                    key,
                    ArgValue(
                        kind="address",
                        value=target,
                        memory=ref,
                        text=ins.text(),
                    ),
                )
            else:
                imm = _parse_immediate(src)
                if imm is not None:
                    _assign(
                        args,
                        key,
                        ArgValue(kind="imm", value=imm, text=ins.text()),
                    )
                elif ins.mem_refs:
                    ref = ins.mem_refs[0]
                    target = rip_target(ins, ref)
                    _assign(
                        args,
                        key,
                        ArgValue(
                            kind="mem",
                            value=target,
                            memory=ref,
                            text=ins.text(),
                        ),
                    )
                else:
                    _assign(
                        args,
                        key,
                        ArgValue(kind="reg", register=src, text=ins.text()),
                    )
            continue

    args.complete = all(
        value is not None
        for value in (args.arg0, args.arg1, args.arg2, args.arg3)
    )
    return args


def _stack_slot(dest: str) -> Optional[str]:
    # dest looks like "[rsp + 0x20]" or "[rsp+0x20]"
    cleaned = dest.replace(" ", "")
    if "+0x20]" in cleaned:
        return "20"
    if "+0x28]" in cleaned:
        return "28"
    return None


def _assign(args: CallArgs, key: str, value: ArgValue) -> None:
    if key == "arg0" and args.arg0 is None:
        args.arg0 = value
    elif key == "arg1" and args.arg1 is None:
        args.arg1 = value
    elif key == "arg2" and args.arg2 is None:
        args.arg2 = value
    elif key == "arg3" and args.arg3 is None:
        args.arg3 = value


def read_pointer(section: SectionInfo, pe: PEInfo, rva: int) -> Optional[int]:
    """Read a pointer-sized value at an RVA inside a section."""
    offset = section.rva_to_offset(rva)
    if offset is None:
        return None
    raw = section.data[offset - section.pointer_to_raw_data :][:8]
    if len(raw) < 8:
        return None
    return struct.unpack("<Q", raw)[0]


def resolve_stored_pointer(
    instructions: list[InstructionInfo],
    pe: PEInfo,
    section: SectionInfo,
    slot_rva: int,
    search_window: int = 400,
) -> Optional[int]:
    """Resolve a value written to a data slot by the loader.

    The loader computes a pointer with ``lea`` and stores it into a slot that
    is later read at the call site.  The slot is zero in the static file, so
    the value has to be recovered by tracing the register assignment.
    Returns an RVA, or ``None``.
    """
    store_index: Optional[int] = None
    for index, ins in enumerate(instructions):
        if not ins.mnemonic.startswith("mov"):
            continue
        for ref in ins.mem_refs:
            if rip_target(ins, ref) == slot_rva:
                store_index = index
                break
        if store_index is not None:
            break
    if store_index is None:
        return None

    store = instructions[store_index]
    operands = _split_operands(store.op_str)
    if len(operands) < 2:
        return None
    source = operands[1].strip().lower()

    for index in range(store_index - 1, max(0, store_index - search_window) - 1, -1):
        ins = instructions[index]
        ops = _split_operands(ins.op_str)
        if not ops:
            continue
        if ops[0].strip().lower() != source:
            continue
        if ins.mnemonic == "lea" and ins.mem_refs:
            target = rip_target(ins, ins.mem_refs[0])
            if target is not None:
                return target
        if ins.mnemonic.startswith("mov") and len(ops) >= 2:
            immediate = _parse_immediate(ops[1])
            if immediate is not None:
                return pe.va_to_rva(immediate)
            if ins.mem_refs:
                target = rip_target(ins, ins.mem_refs[0])
                if target is not None:
                    pointer = read_pointer(section, pe, target)
                    if pointer is not None:
                        return pe.va_to_rva(pointer)
    return None


def find_string(section: SectionInfo, needle: str, limit: int = 0x4000) -> Optional[int]:
    """Return the file offset of an ASCII string inside the section prefix."""
    encoded = needle.encode("ascii", "ignore")
    data = section.data[:limit]
    if not isinstance(data, (bytes, bytearray)):
        data = bytes(data)
    index = data.find(encoded)
    if index < 0:
        return None
    return section.pointer_to_raw_data + index


def find_rel32_call_targets(
    section: SectionInfo, start: int, end: int
) -> list[tuple[int, int]]:
    """Scan for ``E8 rel32`` calls in [start, end) and return (offset, target_rva)."""
    results: list[tuple[int, int]] = []
    data = section.data
    end = min(end, len(data) - 5)
    for offset in range(max(0, start), max(0, end)):
        if data[offset] != 0xE8:
            continue
        rel = struct.unpack("<i", data[offset + 1 : offset + 5])[0]
        target_rva = section.virtual_address + offset + 5 + rel
        results.append((offset, target_rva))
    return results
