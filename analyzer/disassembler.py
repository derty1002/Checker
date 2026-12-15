"""Capstone wrapper and a small control-flow graph builder.

Capstone is optional.  When it is missing, the rest of the detector still
parses the PE and applies signature/structural rules, but reports that code
analysis was not available instead of pretending the file is clean.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Iterable, Optional

from .models import PEInfo, SectionInfo

try:
    from capstone import Cs, CS_ARCH_X86, CS_MODE_32, CS_MODE_64
    from capstone.x86 import (
        X86_OP_IMM,
        X86_OP_MEM,
        X86_OP_REG,
        X86_REG_RIP,
    )

    CAPSTONE_AVAILABLE = True
except Exception:  # pragma: no cover - environment dependent
    Cs = None  # type: ignore
    CS_ARCH_X86 = CS_MODE_32 = CS_MODE_64 = None  # type: ignore
    X86_OP_IMM = X86_OP_MEM = X86_OP_REG = X86_REG_RIP = None  # type: ignore
    CAPSTONE_AVAILABLE = False


CONDITIONAL_JUMPS = {
    "ja", "jae", "jb", "jbe", "jc", "je", "jg", "jge", "jl", "jle",
    "jna", "jnae", "jnb", "jnbe", "jnc", "jne", "jng", "jnge", "jnl",
    "jnle", "jno", "jnp", "jns", "jnz", "jo", "jp", "jpe", "jpo", "js",
    "jz", "jcxz", "jecxz", "jrcxz", "loop", "loope", "loopne",
}


@dataclass
class MemRef:
    base: Optional[str]
    index: Optional[str]
    scale: int
    displacement: int
    segment: Optional[str]
    size: int = 0

    def to_dict(self) -> dict:
        return {
            "base": self.base,
            "index": self.index,
            "scale": self.scale,
            "displacement": self.displacement,
            "displacement_hex": f"0x{self.displacement:X}",
            "segment": self.segment,
            "size": self.size,
        }


@dataclass
class InstructionInfo:
    address: int  # virtual address
    rva: int
    file_offset: Optional[int]
    size: int
    mnemonic: str
    op_str: str
    bytes: bytes
    groups: set[str] = field(default_factory=set)
    operands: list = field(default_factory=list)
    mem_refs: list[MemRef] = field(default_factory=list)
    immediates: list[int] = field(default_factory=list)
    direct_target_va: Optional[int] = None

    # ---- classification ------------------------------------------------
    @property
    def is_call(self) -> bool:
        return self.mnemonic.startswith("call")

    @property
    def is_jump(self) -> bool:
        return self.mnemonic.startswith("j") or self.mnemonic in CONDITIONAL_JUMPS

    @property
    def is_unconditional_jump(self) -> bool:
        return self.mnemonic == "jmp"

    @property
    def is_conditional_jump(self) -> bool:
        return self.mnemonic in CONDITIONAL_JUMPS

    @property
    def is_return(self) -> bool:
        return self.mnemonic.startswith("ret")

    @property
    def is_terminal(self) -> bool:
        return (
            self.is_return
            or self.mnemonic in ("int3", "hlt", "ud2")
            or self.is_unconditional_jump
        )

    @property
    def is_indirect_call(self) -> bool:
        return self.is_call and self.direct_target_va is None

    @property
    def is_indirect_jump(self) -> bool:
        return self.is_unconditional_jump and self.direct_target_va is None

    @property
    def is_padding(self) -> bool:
        return bool(self.bytes) and all(b == 0 for b in self.bytes)

    def mem_ref(self, displacement: Optional[int] = None) -> Optional[MemRef]:
        for ref in self.mem_refs:
            if displacement is None or ref.displacement == displacement:
                return ref
        return None

    def has_immediate(self, value: int) -> bool:
        return value in self.immediates

    def text(self) -> str:
        return f"{self.mnemonic} {self.op_str}".strip()

    def to_dict(self) -> dict:
        return {
            "address": self.address,
            "address_hex": f"0x{self.address:X}",
            "rva": self.rva,
            "rva_hex": f"0x{self.rva:X}",
            "file_offset": self.file_offset,
            "file_offset_hex": (
                f"0x{self.file_offset:X}" if self.file_offset is not None else None
            ),
            "size": self.size,
            "mnemonic": self.mnemonic,
            "op_str": self.op_str,
            "bytes": self.bytes.hex(),
            "mem_refs": [m.to_dict() for m in self.mem_refs],
            "immediates": [f"0x{v:X}" for v in self.immediates],
            "direct_target_va": self.direct_target_va,
            "direct_target_rva": (
                self.direct_target_va - 0  # filled by caller when needed
            ),
        }


@dataclass
class CFGEdge:
    source_rva: int
    target_rva: Optional[int]
    kind: str  # direct | conditional | fallthrough | indirect | call
    instruction: InstructionInfo

    def to_dict(self) -> dict:
        return {
            "source_rva": self.source_rva,
            "source_rva_hex": f"0x{self.source_rva:X}",
            "target_rva": self.target_rva,
            "target_rva_hex": (
                f"0x{self.target_rva:X}" if self.target_rva is not None else None
            ),
            "kind": self.kind,
            "instruction": self.instruction.text(),
        }


@dataclass
class BasicBlock:
    start_rva: int
    end_rva: int
    instructions: list[InstructionInfo] = field(default_factory=list)
    successors: list[CFGEdge] = field(default_factory=list)

    @property
    def terminator(self) -> Optional[InstructionInfo]:
        return self.instructions[-1] if self.instructions else None

    def to_dict(self) -> dict:
        return {
            "start_rva": self.start_rva,
            "start_rva_hex": f"0x{self.start_rva:X}",
            "end_rva": self.end_rva,
            "end_rva_hex": f"0x{self.end_rva:X}",
            "instruction_count": len(self.instructions),
            "successors": [edge.to_dict() for edge in self.successors],
        }


@dataclass
class CFG:
    start_rvas: list[int] = field(default_factory=list)
    blocks: list[BasicBlock] = field(default_factory=list)
    instructions: dict[int, InstructionInfo] = field(default_factory=dict)
    edges: list[CFGEdge] = field(default_factory=list)
    errors: list[str] = field(default_factory=list)
    truncated: bool = False

    @property
    def instruction_count(self) -> int:
        return len(self.instructions)

    def sorted_instructions(self) -> list[InstructionInfo]:
        return [self.instructions[rva] for rva in sorted(self.instructions)]

    def cross_section_edges(self, pe: PEInfo, section: SectionInfo) -> list[CFGEdge]:
        result = []
        for edge in self.edges:
            if edge.target_rva is None:
                continue
            if not section.contains_rva(edge.target_rva):
                result.append(edge)
        return result

    def to_dict(self) -> dict:
        return {
            "start_rvas": [f"0x{rva:X}" for rva in self.start_rvas],
            "block_count": len(self.blocks),
            "instruction_count": len(self.instructions),
            "edge_count": len(self.edges),
            "truncated": self.truncated,
            "errors": self.errors,
            "blocks": [block.to_dict() for block in self.blocks],
        }


class Disassembler:
    def __init__(self, pe: PEInfo):
        self.pe = pe
        self.available = CAPSTONE_AVAILABLE
        self.errors: list[str] = []
        self._md = None
        if not self.available:
            self.errors.append(
                "capstone is not installed; machine-code analysis is unavailable"
            )
            return
        try:
            mode = CS_MODE_64 if pe.is_64 else CS_MODE_32
            self._md = Cs(CS_ARCH_X86, mode)
            self._md.detail = True
            self._md.skipdata = False
        except Exception as exc:  # pragma: no cover
            self.available = False
            self.errors.append(f"capstone initialisation failed: {exc}")

    # ---- low-level ---------------------------------------------------
    def disasm(
        self,
        data: bytes,
        rva: int,
        *,
        count: int = 0,
        max_bytes: Optional[int] = None,
    ) -> list[InstructionInfo]:
        if not self.available or self._md is None or not data:
            return []
        if max_bytes is not None:
            data = data[:max_bytes]
        address = self.pe.image_base + rva
        result: list[InstructionInfo] = []
        try:
            for ins in self._md.disasm(data, address, count=count):
                info = self._make_instruction(ins, rva)
                if info is not None:
                    result.append(info)
                if count and len(result) >= count:
                    break
        except Exception as exc:  # pragma: no cover
            self.errors.append(f"capstone disassembly error at RVA 0x{rva:X}: {exc}")
        return result

    def disasm_one(self, data: bytes, rva: int) -> Optional[InstructionInfo]:
        instructions = self.disasm(data, rva, count=1)
        return instructions[0] if instructions else None

    def disasm_lite(
        self,
        data: bytes,
        rva: int,
        *,
        count: int = 0,
        max_bytes: Optional[int] = None,
    ) -> list[tuple[int, int, str, str]]:
        """Fast ``(address, size, mnemonic, op_str)`` decoding.

        Heuristic validation of hundreds of thousands of candidate offsets does
        not need operand details.  Capstone's lite mode avoids building Python
        operand objects and is several times faster than ``disasm``.
        """
        if not self.available or self._md is None or not data:
            return []
        if max_bytes is not None:
            data = data[:max_bytes]
        address = self.pe.image_base + rva
        try:
            return list(self._md.disasm_lite(data, address, count=count))
        except Exception as exc:  # pragma: no cover
            self.errors.append(f"capstone lite disassembly error at RVA 0x{rva:X}: {exc}")
            return []

    def disasm_block(
        self,
        data: bytes,
        rva: int,
        *,
        max_instructions: int = 128,
        max_bytes: Optional[int] = None,
    ) -> list[InstructionInfo]:
        """Decode a basic block and stop at the first terminator.

        Decoding a fixed 128-instruction window and then discarding everything
        after a branch is very expensive: typical blocks are only a handful of
        instructions, so most of Capstone's detailed decoding was wasted.  The
        resulting instruction list is identical to the prefix that the CFG
        builder would have kept.
        """
        if not self.available or self._md is None or not data:
            return []
        if max_bytes is not None:
            data = data[:max_bytes]
        result: list[InstructionInfo] = []
        offset = 0
        while len(result) < max_instructions and offset < len(data):
            step = self.disasm(
                data[offset:],
                rva + offset,
                count=1,
                max_bytes=len(data) - offset,
            )
            if not step:
                break
            instruction = step[0]
            result.append(instruction)
            if instruction.size <= 0:
                break
            offset += instruction.size
            if (
                instruction.is_padding
                or instruction.is_unconditional_jump
                or instruction.is_conditional_jump
                or instruction.is_return
                or instruction.mnemonic in ("int3", "hlt", "ud2")
            ):
                break
        return result

    def _make_instruction(self, ins, base_rva: int) -> Optional[InstructionInfo]:
        try:
            rva = ins.address - self.pe.image_base
            offset = self.pe.rva_to_offset(rva)
            mem_refs: list[MemRef] = []
            immediates: list[int] = []
            direct_target_va: Optional[int] = None
            for op in ins.operands:
                if op.type == X86_OP_MEM:
                    segment = None
                    try:
                        segment = ins.reg_name(op.mem.segment) if op.mem.segment else None
                    except Exception:
                        segment = None
                    base = None
                    index = None
                    try:
                        base = ins.reg_name(op.mem.base) if op.mem.base else None
                    except Exception:
                        pass
                    try:
                        index = ins.reg_name(op.mem.index) if op.mem.index else None
                    except Exception:
                        pass
                    mem_refs.append(
                        MemRef(
                            base=base,
                            index=index,
                            scale=op.mem.scale,
                            displacement=op.mem.disp,
                            segment=segment,
                            size=op.size,
                        )
                    )
                elif op.type == X86_OP_IMM:
                    immediates.append(op.imm)
                    if (
                        ins.mnemonic.startswith("call")
                        or ins.mnemonic.startswith("j")
                        or ins.mnemonic in CONDITIONAL_JUMPS
                    ):
                        direct_target_va = op.imm
                elif op.type == X86_OP_REG:
                    pass
            return InstructionInfo(
                address=ins.address,
                rva=rva,
                file_offset=offset,
                size=ins.size,
                mnemonic=ins.mnemonic,
                op_str=ins.op_str,
                bytes=bytes(ins.bytes),
                groups=set(ins.groups),
                operands=list(ins.operands),
                mem_refs=mem_refs,
                immediates=immediates,
                direct_target_va=direct_target_va,
            )
        except Exception:
            return None

    # ---- section helpers --------------------------------------------
    def section_bytes(
        self,
        section: SectionInfo,
        start_rva: Optional[int] = None,
        *,
        limit: Optional[int] = None,
    ) -> tuple[bytes, int]:
        """Return bytes starting at ``start_rva``.

        ``limit`` bounds the slice.  Callers that decode a single block or a
        few instructions must pass it: slicing the unbounded remainder of a
        200 MB section on every lookup would copy gigabytes of data.
        """
        if start_rva is None:
            data = section.data if limit is None else section.data[:limit]
            return (
                data if isinstance(data, bytes) else bytes(data),
                section.virtual_address,
            )
        delta = start_rva - section.virtual_address
        if delta < 0 or delta >= len(section.data):
            return b"", start_rva
        if limit is None:
            data = section.data[delta:]
        else:
            data = section.data[delta : delta + limit]
        # Capstone expects a real bytes object; the slice is bounded by the
        # callers (block size / a few instructions), so this copy is tiny.
        return (data if isinstance(data, bytes) else bytes(data)), start_rva

    def disasm_section(
        self,
        section: SectionInfo,
        *,
        start_rva: Optional[int] = None,
        max_instructions: int = 5000,
        max_bytes: Optional[int] = None,
    ) -> list[InstructionInfo]:
        data, rva = self.section_bytes(section, start_rva, limit=max_bytes)
        if not data:
            return []
        return self.disasm(data, rva, count=max_instructions)

    def is_inside_string(
        self, section: SectionInfo, rva: int, *, min_length: int = 6
    ) -> bool:
        """Return True if ``rva`` points inside a printable ASCII run.

        Address-taken LEA targets frequently point at API name strings; those
        must not be mistaken for function entry points.  Only the run around
        ``rva`` is inspected (capped at 4 KB), so this stays O(1) even for a
        multi-hundred-megabyte section.
        """
        offset = rva - section.virtual_address
        data = section.data
        if offset < 0 or offset >= len(data):
            return False
        # API names and other meaningful strings are at least six characters;
        # shorter printable runs are frequently just coincidental code bytes.
        start = offset
        limit = max(0, offset - 0x1000)
        while start > limit and 0x20 <= data[start - 1] <= 0x7E:
            start -= 1
        end = offset
        end_limit = min(len(data), start + 0x1000)
        while end < end_limit and 0x20 <= data[end] <= 0x7E:
            end += 1
        return end - start >= min_length

    def is_valid_code_at(
        self, section: SectionInfo, rva: int, *, min_instructions: int = 6
    ) -> bool:
        """Heuristically decide whether a byte offset looks like real code.

        This is used only to decide whether an address-taken RIP-relative
        target is worth following.  It is not a security judgement.
        """
        if not self.available:
            return False
        if self.is_inside_string(section, rva):
            return False
        data, start = self.section_bytes(section, rva, limit=256)
        if not data:
            return False
        instructions = self.disasm_lite(
            data, start, count=min_instructions + 2
        )
        if len(instructions) < min_instructions:
            return False
        base_address = self.pe.image_base + start
        good = 0
        for address, size, mnemonic, _op_str in instructions:
            if mnemonic in ("invalid", "(bad)", "db"):
                break
            if size <= 0:
                break
            offset = address - base_address
            chunk = data[offset : offset + size] if 0 <= offset < len(data) else b""
            if chunk and not any(chunk):
                break
            good += 1
            if mnemonic.startswith("ret") or mnemonic == "jmp":
                break
        if good < min_instructions:
            return False
        structural = 0
        for _address, _size, mnemonic, _op_str in instructions[:good]:
            if (
                mnemonic.startswith("call")
                or mnemonic.startswith("j")
                or mnemonic.startswith("ret")
                or mnemonic in CONDITIONAL_JUMPS
                or mnemonic.startswith(
                    ("push", "pop", "sub", "mov", "lea", "test", "cmp")
                )
            ):
                structural += 1
        return structural >= max(3, good // 2)

    def is_function_like_at(
        self, section: SectionInfo, rva: int, *, min_instructions: int = 5
    ) -> bool:
        """Stricter prologue check used for LEA/address-taken targets.

        A string such as ``"CreateThread"`` can decode into a few plausible
        instructions, so the first instruction and the following prologue
        shape are checked explicitly.
        """
        if not self.available:
            return False
        if self.is_inside_string(section, rva):
            return False
        data, start = self.section_bytes(section, rva, limit=256)
        if not data:
            return False
        instructions = self.disasm_lite(data, start, count=10)
        if len(instructions) < 3:
            return False
        if any(
            mnemonic in ("invalid", "(bad)", "db") or size <= 0
            for _address, size, mnemonic, _op_str in instructions
        ):
            return False

        first_mnemonic = instructions[0][2]
        first_op_str = instructions[0][3]
        # A data stub that begins with a call and then immediately returns is
        # not a plausible function entry.
        if first_mnemonic.startswith("call") and any(
            item[2].startswith("ret") for item in instructions[1:4]
        ):
            return False
        score = 0
        if first_mnemonic.startswith(
            ("push", "sub", "mov", "lea", "xor", "call", "jmp")
        ):
            score += 1
        if first_mnemonic.startswith("push") or first_mnemonic.startswith("sub"):
            score += 1
        if first_mnemonic.startswith("call"):
            score += 1
        for _address, _size, mnemonic, op_str in instructions[:5]:
            if mnemonic == "push" and "rbp" in op_str:
                score += 1
            if mnemonic == "mov" and op_str.replace(" ", "") in (
                "rbp,rsp",
                "ebp,esp",
            ):
                score += 2
            if mnemonic == "sub" and "rsp" in op_str:
                score += 2
            if mnemonic == "mov" and "rsp" in op_str and "[" in op_str:
                score += 1
            if mnemonic == "endbr64":
                score += 1
        # A short, complete function is also plausible.
        for index, item in enumerate(instructions[:4]):
            if item[2].startswith("ret"):
                if index <= 2 and any(
                    other[2] == "xor" for other in instructions[: index + 1]
                ):
                    score += 2
                break
        return score >= 2

    # ---- CFG ---------------------------------------------------------
    def build_cfg(
        self,
        section: SectionInfo,
        start_rva: int,
        *,
        max_instructions: int = 5000,
        max_blocks: int = 512,
        max_block_bytes: int = 1024,
        follow_address_taken: bool = True,
        max_address_taken_rva: Optional[int] = None,
        extra_starts: Optional[Iterable[int]] = None,
    ) -> CFG:
        cfg = CFG(start_rvas=[start_rva])
        if not self.available:
            cfg.errors.append("capstone is unavailable")
            return cfg
        worklist: list[int] = [start_rva]
        if extra_starts:
            worklist.extend(extra_starts)
        seen_instruction_rvas: set[int] = set()
        seen_block_starts: set[int] = set()
        block_index = 0

        while worklist and len(cfg.instructions) < max_instructions and block_index < max_blocks:
            block_start = worklist.pop(0)
            if block_start in seen_block_starts:
                continue
            seen_block_starts.add(block_start)
            if not section.contains_rva(block_start):
                continue
            data, start = self.section_bytes(
                section, block_start, limit=max_block_bytes
            )
            if not data:
                continue
            block = BasicBlock(start_rva=block_start, end_rva=block_start)
            edge_start = len(cfg.edges)
            block_instructions = self.disasm_block(
                data,
                start,
                max_instructions=128,
                max_bytes=max_block_bytes,
            )
            if not block_instructions:
                continue

            for ins in block_instructions:
                if ins.rva in seen_instruction_rvas:
                    # A branch into the middle of an already decoded block.
                    break
                seen_instruction_rvas.add(ins.rva)
                cfg.instructions[ins.rva] = ins
                block.instructions.append(ins)
                block.end_rva = ins.rva + ins.size

                if ins.is_padding:
                    break

                if ins.is_call:
                    if ins.direct_target_va is not None:
                        target_rva = ins.direct_target_va - self.pe.image_base
                        if section.contains_rva(target_rva):
                            cfg.edges.append(
                                CFGEdge(ins.rva, target_rva, "call", ins)
                            )
                            worklist.append(target_rva)
                        else:
                            cfg.edges.append(
                                CFGEdge(ins.rva, target_rva, "call", ins)
                            )
                    else:
                        cfg.edges.append(CFGEdge(ins.rva, None, "indirect", ins))
                    continue

                if ins.is_unconditional_jump:
                    if ins.direct_target_va is not None:
                        target_rva = ins.direct_target_va - self.pe.image_base
                        cfg.edges.append(CFGEdge(ins.rva, target_rva, "direct", ins))
                        if section.contains_rva(target_rva):
                            worklist.append(target_rva)
                    else:
                        cfg.edges.append(CFGEdge(ins.rva, None, "indirect", ins))
                    break

                if ins.is_conditional_jump:
                    if ins.direct_target_va is not None:
                        target_rva = ins.direct_target_va - self.pe.image_base
                        cfg.edges.append(
                            CFGEdge(ins.rva, target_rva, "conditional", ins)
                        )
                        if section.contains_rva(target_rva):
                            worklist.append(target_rva)
                    else:
                        cfg.edges.append(CFGEdge(ins.rva, None, "indirect", ins))
                    fallthrough = ins.rva + ins.size
                    if section.contains_rva(fallthrough):
                        cfg.edges.append(
                            CFGEdge(ins.rva, fallthrough, "fallthrough", ins)
                        )
                        worklist.append(fallthrough)
                    break

                if ins.is_return or ins.mnemonic in ("int3", "hlt", "ud2"):
                    break

            # Every edge whose source is in this block was appended while the
            # block was decoded, so a slice is both exact and O(1).
            block.successors = cfg.edges[edge_start:]
            cfg.blocks.append(block)
            block_index += 1

            if follow_address_taken:
                for ins in block.instructions:
                    for target in self._address_taken_targets(section, ins):
                        if max_address_taken_rva is not None and target > max_address_taken_rva:
                            continue
                        if target not in seen_block_starts and section.contains_rva(target):
                            worklist.append(target)

            if len(cfg.instructions) >= max_instructions:
                cfg.truncated = True
                break

        if worklist:
            cfg.truncated = True
        return cfg

    def _address_taken_targets(
        self, section: SectionInfo, ins: InstructionInfo
    ) -> list[int]:
        targets: list[int] = []
        if ins.mnemonic == "lea":
            for ref in ins.mem_refs:
                if ref.base and ref.base.lower() in ("rip", "eip"):
                    target = ins.rva + ins.size + ref.displacement
                    if section.contains_rva(target) and self.is_function_like_at(
                        section, target
                    ):
                        targets.append(target)
        if ins.mnemonic.startswith("mov") and ins.immediates:
            for imm in ins.immediates:
                target = imm - self.pe.image_base
                if section.contains_rva(target) and self.is_function_like_at(
                    section, target
                ):
                    targets.append(target)
        return targets


def is_code_like(disassembler: Disassembler, section: SectionInfo, rva: int) -> bool:
    return disassembler.is_valid_code_at(section, rva)
