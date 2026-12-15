"""Control-flow analysis of the entry-point region.

The modifier wraps the original program: it saves the complete register state,
runs a loader, and finally restores the registers and jumps to the original
entry point in another (earlier) executable section.  This module looks for
that hand-off shape and for cross-section transfers in general.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Optional

from .disassembler import CFG, CFGEdge, Disassembler, InstructionInfo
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


@dataclass
class CrossSectionTransfer:
    source_rva: int
    target_rva: int
    kind: str  # jump | call
    target_section: Optional[str]
    target_executable: bool
    target_lower: bool
    instruction: str

    def to_dict(self) -> dict:
        return {
            "source_rva": self.source_rva,
            "source_rva_hex": f"0x{self.source_rva:X}",
            "target_rva": self.target_rva,
            "target_rva_hex": f"0x{self.target_rva:X}",
            "kind": self.kind,
            "target_section": self.target_section,
            "target_executable": self.target_executable,
            "target_lower": self.target_lower,
            "instruction": self.instruction,
        }


@dataclass
class RestoreJump:
    jump_rva: int
    target_rva: int
    pop_count: int
    has_popf: bool
    has_add_rsp: bool
    target_section: Optional[str]
    target_lower: bool

    def to_dict(self) -> dict:
        return {
            "jump_rva": self.jump_rva,
            "jump_rva_hex": f"0x{self.jump_rva:X}",
            "target_rva": self.target_rva,
            "target_rva_hex": f"0x{self.target_rva:X}",
            "pop_count": self.pop_count,
            "has_popf": self.has_popf,
            "has_add_rsp": self.has_add_rsp,
            "target_section": self.target_section,
            "target_lower": self.target_lower,
        }


@dataclass
class ControlFlowAnalysis:
    available: bool = False
    cfg: Optional[CFG] = None
    instruction_count: int = 0
    block_count: int = 0
    edge_count: int = 0
    truncated: bool = False
    indirect_calls: int = 0
    cross_section: list[CrossSectionTransfer] = field(default_factory=list)
    restore_jumps: list[RestoreJump] = field(default_factory=list)
    entry_register_save: bool = False
    entry_push_count: int = 0
    entry_has_pushf: bool = False
    backward_handoff: bool = False
    handoff_target: Optional[int] = None
    score: float = 0.0
    findings: list[Finding] = field(default_factory=list)
    notes: list[str] = field(default_factory=list)

    def to_dict(self) -> dict:
        return {
            "available": self.available,
            "instruction_count": self.instruction_count,
            "block_count": self.block_count,
            "edge_count": self.edge_count,
            "truncated": self.truncated,
            "indirect_calls": self.indirect_calls,
            "cross_section": [item.to_dict() for item in self.cross_section],
            "restore_jumps": [item.to_dict() for item in self.restore_jumps],
            "entry_register_save": self.entry_register_save,
            "entry_push_count": self.entry_push_count,
            "entry_has_pushf": self.entry_has_pushf,
            "backward_handoff": self.backward_handoff,
            "handoff_target": self.handoff_target,
            "handoff_target_hex": (
                f"0x{self.handoff_target:X}"
                if self.handoff_target is not None
                else None
            ),
            "score": round(self.score, 2),
            "notes": self.notes,
        }


def _section_for(pe: PEInfo, rva: int) -> Optional[SectionInfo]:
    return pe.section_by_rva(rva)


def _is_pop(ins: InstructionInfo) -> bool:
    return ins.mnemonic.startswith("pop")


def _is_popf(ins: InstructionInfo) -> bool:
    return ins.mnemonic in ("popfq", "popfd", "popf")


def _is_add_rsp(ins: InstructionInfo) -> bool:
    return ins.mnemonic == "add" and ins.op_str.replace(" ", "").startswith(
        ("rsp,", "esp,")
    )


def analyze_control_flow(
    pe: PEInfo,
    disassembler: Optional[Disassembler],
    *,
    code_window: int = 0x4000,
    max_instructions: int = 4000,
    max_blocks: int = 1024,
    max_block_bytes: int = 1024,
) -> ControlFlowAnalysis:
    analysis = ControlFlowAnalysis()
    if disassembler is None or not disassembler.available:
        analysis.notes.append("capstone unavailable; control-flow analysis skipped")
        return analysis

    ep_section = pe.entry_point_section
    if ep_section is None:
        analysis.notes.append("entry point is outside every section")
        return analysis

    cfg: CFG = disassembler.build_cfg(
        ep_section,
        pe.entry_point,
        max_instructions=max_instructions,
        max_blocks=max_blocks,
        max_block_bytes=max_block_bytes,
        follow_address_taken=True,
        max_address_taken_rva=pe.entry_point + code_window,
    )
    analysis.available = True
    analysis.cfg = cfg
    analysis.instruction_count = cfg.instruction_count
    analysis.block_count = len(cfg.blocks)
    analysis.edge_count = len(cfg.edges)
    analysis.truncated = cfg.truncated
    if cfg.errors:
        analysis.notes.extend(cfg.errors)

    instructions = cfg.sorted_instructions()
    if not instructions:
        analysis.notes.append("no instructions could be decoded at the entry point")
        return analysis

    # ---- entry register save -----------------------------------------
    head = instructions[:24]
    analysis.entry_has_pushf = any(_is_popf(i) or i.mnemonic in ("pushfq", "pushfd") for i in head)
    analysis.entry_push_count = sum(1 for i in head if i.mnemonic.startswith("push"))
    analysis.entry_register_save = (
        analysis.entry_has_pushf and analysis.entry_push_count >= 8
    )

    # ---- indirect calls ----------------------------------------------
    for ins in instructions:
        if ins.is_indirect_call:
            analysis.indirect_calls += 1

    # ---- cross-section transfers -------------------------------------
    for edge in cfg.edges:
        if edge.target_rva is None:
            continue
        target_section = _section_for(pe, edge.target_rva)
        if target_section is None:
            continue
        if target_section.index == ep_section.index:
            continue
        kind = "call" if edge.kind == "call" else "jump"
        transfer = CrossSectionTransfer(
            source_rva=edge.source_rva,
            target_rva=edge.target_rva,
            kind=kind,
            target_section=target_section.name,
            target_executable=target_section.is_executable,
            target_lower=edge.target_rva < ep_section.virtual_address,
            instruction=edge.instruction.text(),
        )
        analysis.cross_section.append(transfer)

    # ---- restore + jump pattern --------------------------------------
    by_rva = cfg.instructions
    for ins in instructions:
        if not ins.is_unconditional_jump or ins.direct_target_va is None:
            continue
        target_rva = ins.direct_target_va - pe.image_base
        target_section = _section_for(pe, target_rva)
        if target_section is None:
            continue
        if target_section.index == ep_section.index:
            continue
        # Look back over the preceding instructions for the register restore.
        predecessors = [
            by_rva[rva]
            for rva in sorted(by_rva)
            if rva < ins.rva and rva >= ins.rva - 0x120
        ][-24:]
        pop_count = sum(1 for item in predecessors if _is_pop(item))
        has_popf = any(_is_popf(item) for item in predecessors)
        has_add_rsp = any(_is_add_rsp(item) for item in predecessors)
        if pop_count >= 6 and has_popf:
            restore = RestoreJump(
                jump_rva=ins.rva,
                target_rva=target_rva,
                pop_count=pop_count,
                has_popf=has_popf,
                has_add_rsp=has_add_rsp,
                target_section=target_section.name,
                target_lower=target_rva < ep_section.virtual_address,
            )
            analysis.restore_jumps.append(restore)
            if target_section.is_executable and restore.target_lower:
                analysis.backward_handoff = True
                if analysis.handoff_target is None:
                    analysis.handoff_target = target_rva

    # Fall back to a cross-section jump to an earlier executable section even
    # if the restore sequence was split across basic blocks.
    if not analysis.backward_handoff:
        for transfer in analysis.cross_section:
            if (
                transfer.kind == "jump"
                and transfer.target_executable
                and transfer.target_lower
            ):
                analysis.backward_handoff = True
                analysis.handoff_target = transfer.target_rva
                break

    # ---- score --------------------------------------------------------
    score = 0.0
    if analysis.entry_register_save:
        score += 0.5
    if analysis.restore_jumps:
        score += 1.5
    if analysis.backward_handoff:
        score += 1.0
    if analysis.cross_section and not analysis.backward_handoff:
        score += 0.25
    analysis.score = min(3.0, score)

    # ---- findings -----------------------------------------------------
    if analysis.backward_handoff:
        target = analysis.handoff_target
        target_hex = f"0x{target:X}" if target is not None else "?"
        analysis.findings.append(
            Finding(
                id="CFG_BACKWARD_HANDOFF",
                title="Entry code hands control back to an earlier executable section",
                description=(
                    "Control transfers from the entry-point section to a lower RVA in "
                    "another executable section.  In an appended loader this is the "
                    "classic 'run the wrapper, then jump to the original program' shape."
                ),
                severity=STRONG,
                confidence=MEDIUM,
                family="handoff",
                module="control_flow",
                rva=target,
                file_offset=pe.rva_to_offset(target) if target is not None else None,
                section=ep_section.name,
                evidence=(
                    f"cross-section transfer to {target_hex} "
                    f"({_section_for(pe, target).name if target is not None and _section_for(pe, target) else '?'})"
                ),
                details={
                    "handoff_target": target,
                    "cross_section": [t.to_dict() for t in analysis.cross_section],
                },
            )
        )

    if analysis.restore_jumps:
        restore = analysis.restore_jumps[0]
        analysis.findings.append(
            Finding(
                id="CFG_RESTORE_AND_JUMP",
                title="Register state is restored before the cross-section jump",
                description=(
                    "A long sequence of pop instructions (including popfq) precedes a jump "
                    "out of the entry-point section.  This preserves the original program's "
                    "register state across the injected wrapper."
                ),
                severity=STRONG,
                confidence=HIGH if restore.has_popf else MEDIUM,
                family="handoff",
                module="control_flow",
                rva=restore.jump_rva,
                file_offset=pe.rva_to_offset(restore.jump_rva),
                section=ep_section.name,
                evidence=(
                    f"jmp at RVA 0x{restore.jump_rva:X} to 0x{restore.target_rva:X} after "
                    f"{restore.pop_count} pops (popf={restore.has_popf})"
                ),
                details=restore.to_dict(),
            )
        )

    if analysis.entry_register_save:
        analysis.findings.append(
            Finding(
                id="CFG_ENTRY_REGISTER_SAVE",
                title="Entry point saves the full register state",
                description=(
                    "The entry point starts with pushfq and a large number of pushes.  This "
                    "is how a wrapper preserves the original process state, but some "
                    "legitimate wrappers do the same."
                ),
                severity=WEAK,
                confidence=MEDIUM,
                family="handoff",
                module="control_flow",
                rva=pe.entry_point,
                file_offset=pe.rva_to_offset(pe.entry_point),
                section=ep_section.name,
                evidence=(
                    f"pushf={analysis.entry_has_pushf}, "
                    f"pushes={analysis.entry_push_count}"
                ),
            )
        )

    if analysis.cross_section and not analysis.backward_handoff:
        analysis.findings.append(
            Finding(
                id="CFG_CROSS_SECTION",
                title="Cross-section control transfer",
                description=(
                    "Control flows from the entry-point section into another section.  This "
                    "is common in normal programs and is informational without the hand-off "
                    "shape."
                ),
                severity=INFO,
                confidence=LOW,
                family="handoff",
                module="control_flow",
                evidence="; ".join(
                    f"{t.kind} 0x{t.source_rva:X}->0x{t.target_rva:X} ({t.target_section})"
                    for t in analysis.cross_section[:8]
                ),
                details={"cross_section": [t.to_dict() for t in analysis.cross_section]},
            )
        )

    if analysis.indirect_calls >= 4:
        analysis.notes.append(
            f"{analysis.indirect_calls} indirect calls in the entry-point region"
        )

    return analysis
