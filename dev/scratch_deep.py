import pefile, hashlib
from capstone import *
from capstone.x86 import *

orig=open('samples/HolyCheck_1_original.exe','rb').read()
mod=open('samples/HolyCheck_2_modified.exe','rb').read()
po=pefile.PE(data=orig, fast_load=True); pm=pefile.PE(data=mod, fast_load=True)
print("section equality:")
for i in range(len(po.sections)):
    a=po.sections[i]; b=pm.sections[i]
    da=orig[a.PointerToRawData:a.PointerToRawData+a.SizeOfRawData]
    db=mod[b.PointerToRawData:b.PointerToRawData+b.SizeOfRawData]
    print(i, a.Name, b.Name, da==db, len(da), len(db))
print("headers diff ranges:")
diffs=[i for i in range(0x400) if orig[i]!=mod[i]]
print("first/last", hex(diffs[0]), hex(diffs[-1]), "count", len(diffs))
for i in range(0,0x200,16):
    if any(orig[i+j]!=mod[i+j] for j in range(16)):
        print(f"{i:04x} O: "+" ".join(f"{b:02x}" for b in orig[i:i+16]))
        print(f"     M: "+" ".join(f"{b:02x}" for b in mod[i:i+16]))
print("EP original bytes:", orig[po.OPTIONAL_HEADER.AddressOfEntryPoint - po.sections[0].VirtualAddress + po.sections[0].PointerToRawData:][:32].hex())
print("EP modified target bytes (rva 0xb44c0):", mod[0x400 + (0xb44c0-0x1000):][:32].hex())

# disasm full stub with operands detail
s=pm.sections[-1]; raw=mod[s.PointerToRawData:s.PointerToRawData+0x460]
md=Cs(CS_ARCH_X86, CS_MODE_64); md.detail=True
for ins in md.disasm(raw, pm.OPTIONAL_HEADER.ImageBase+s.VirtualAddress):
    extra=""
    for op in ins.operands:
        if op.type==X86_OP_MEM:
            extra+=f" mem(base={ins.reg_name(op.mem.base)},idx={ins.reg_name(op.mem.index)},scale={op.mem.scale},disp={op.mem.disp:#x},seg={ins.reg_name(op.mem.segment)})"
        elif op.type==X86_OP_IMM:
            extra+=f" imm={op.imm:#x}"
    print(f"{ins.address:#x}: {ins.mnemonic:8} {ins.op_str:45}{extra}")
