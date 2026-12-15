import pefile
from capstone import *
mod=open('samples/HolyCheck_2_modified.exe','rb').read()
pe=pefile.PE(data=mod, fast_load=True); s=pe.sections[-1]
base=pe.OPTIONAL_HEADER.ImageBase+s.VirtualAddress
raw=mod[s.PointerToRawData:s.PointerToRawData+s.SizeOfRawData]
md=Cs(CS_ARCH_X86, CS_MODE_64)
for off in [0x1a0a1e,0x1a05c0,0x1a0a00]:
    print("---",hex(off))
    n=0
    for ins in md.disasm(raw[off:off+0x80], base+off):
        print(f"{ins.address:#x}: {ins.mnemonic} {ins.op_str}")
        n+=1
        if n>=15: break
