from analyzer.pe_parser import parse_pe
from analyzer.disassembler import Disassembler
pe=parse_pe('samples/HolyCheck_2_modified.exe')
d=Disassembler(pe)
sec=pe.entry_point_section
cfg=d.build_cfg(sec, pe.entry_point, max_instructions=3000, max_address_taken_rva=pe.entry_point+0x4000)
print('insns',cfg.instruction_count,'blocks',len(cfg.blocks),'edges',len(cfg.edges),'truncated',cfg.truncated)
print('blocks',[hex(b.start_rva) for b in cfg.blocks])
for e in cfg.cross_section_edges(pe,sec):
    print('cross',hex(e.source_rva),'->',hex(e.target_rva),e.kind,e.instruction.text())
print('last insns:')
for ins in cfg.sorted_instructions()[-20:]:
    print(hex(ins.rva),ins.mnemonic,ins.op_str)
