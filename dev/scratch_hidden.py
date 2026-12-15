import pefile
from capstone import *
from capstone.x86 import *
mod=open('samples/HolyCheck_2_modified.exe','rb').read()
pe=pefile.PE(data=mod, fast_load=True); s=pe.sections[-1]
base=pe.OPTIONAL_HEADER.ImageBase+s.VirtualAddress
raw=mod[s.PointerToRawData:s.PointerToRawData+s.SizeOfRawData]
md=Cs(CS_ARCH_X86, CS_MODE_64); md.detail=True
start=0x1a0a1e
# linear disasm 600 insns
n=0
for ins in md.disasm(raw[start:start+0x2000], base+start):
    print(f"{ins.address:#x}: {ins.mnemonic:8} {ins.op_str}")
    n+=1
    if n>=500: break
print("count",n)
