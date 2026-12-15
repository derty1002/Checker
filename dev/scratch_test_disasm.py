from analyzer.pe_parser import parse_pe
from analyzer.disassembler import Disassembler
pe=parse_pe('samples/HolyCheck_2_modified.exe')
d=Disassembler(pe)
print('available',d.available)
sec=pe.entry_point_section
cfg=d.build_cfg(sec, pe.entry_point, max_instructions=2000)
print('insns',cfg.instruction_count,'blocks',len(cfg.blocks),'edges',len(cfg.edges),'truncated',cfg.truncated)
for ins in cfg.sorted_instructions()[:40]:
    print(f"{ins.rva:#x}: {ins.mnemonic} {ins.op_str}  target={hex(ins.direct_target_va) if ins.direct_target_va else None} mem={[ (m.base,m.index,m.displacement,m.segment) for m in ins.mem_refs]}")
print('cross-section edges:')
for e in cfg.cross_section_edges(pe,sec):
    print(f"  {e.source_rva:#x} -> {e.target_rva:#x} {e.kind} {e.instruction.text()}")
print('starts',[hex(x) for x in cfg.start_rvas])
print('blocks',[hex(b.start_rva) for b in cfg.blocks])
