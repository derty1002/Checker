import pefile
from capstone import *
from capstone.x86 import *
mod=open('samples/HolyCheck_2_modified.exe','rb').read()
pe=pefile.PE(data=mod, fast_load=True); s=pe.sections[-1]
base=pe.OPTIONAL_HEADER.ImageBase+s.VirtualAddress
raw=mod[s.PointerToRawData:s.PointerToRawData+s.SizeOfRawData]
md=Cs(CS_ARCH_X86, CS_MODE_64); md.detail=True
print("LEA at 0x1f6:")
for ins in md.disasm(raw[0x1f6:0x1fd], base+0x1f6):
    print(ins.mnemonic, ins.op_str, [(o.type, hex(o.imm) if o.type==X86_OP_IMM else '') for o in ins.operands])
for off in [0x459,0x45e,0x461,0x1a1e,0x1a00,0x1a20]:
    print(f"\n--- disasm at {off:#x} ---")
    n=0
    for ins in md.disasm(raw[off:off+0x120], base+off):
        print(f"{ins.address:#x}: {ins.mnemonic} {ins.op_str}")
        n+=1
        if n>=25: break
print("\nbytes 0x450-0x4a0:")
for i in range(0x450,0x4a0,16):
    print(f"{i:04x}: "+" ".join(f"{b:02x}" for b in raw[i:i+16]))
print("\nbytes 0x1a10-0x1a50:")
for i in range(0x1a10,0x1a50,16):
    print(f"{i:04x}: "+" ".join(f"{b:02x}" for b in raw[i:i+16]))
