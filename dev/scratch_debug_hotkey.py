import sys
sys.path.insert(0, ".")
from analyzer.pe_parser import parse_pe
from analyzer.disassembler import Disassembler
from analyzer.control_flow_analyzer import analyze_control_flow
from analyzer.code_utils import snapshot_call_args, read_pointer
from analyzer.section_analyzer import analyze_sections
from analyzer.config import Config

pe = parse_pe(r"samples\HolyCheck_2_modified.exe")
dis = Disassembler(pe)
cfg = analyze_control_flow(pe, dis, code_window=0x4000)
instrs = cfg.cfg.sorted_instructions()
sec = pe.entry_point_section

print("calls and args:")
for i, ins in enumerate(instrs):
    if ins.is_call:
        args = snapshot_call_args(instrs, i, window=16)
        print(f"  rva=0x{ins.rva:X} indirect={ins.is_indirect_call} text={ins.text()}")
        print(f"     arg0={args.arg0.to_dict() if args.arg0 else None}")
        print(f"     arg1={args.arg1.to_dict() if args.arg1 else None}")
        print(f"     arg2={args.arg2.to_dict() if args.arg2 else None}")
        print(f"     arg3={args.arg3.to_dict() if args.arg3 else None}")
        if args.arg2 and args.arg2.kind == "mem" and args.arg2.value is not None:
            ptr = read_pointer(sec, pe, args.arg2.value)
            print(f"     slot=0x{args.arg2.value:X} ptr={hex(ptr) if ptr else None} rva={hex(pe.va_to_rva(ptr)) if ptr else None}")

print("\nconditional backward jumps:")
for ins in instrs:
    if ins.is_conditional_jump and ins.direct_target_va is not None:
        tgt_rva = ins.direct_target_va - (ins.address - ins.rva)
        print(f"  rva=0x{ins.rva:X} {ins.text()} target_rva=0x{tgt_rva:X} backward={tgt_rva < ins.rva}")
