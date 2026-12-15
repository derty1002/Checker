import sys, pefile, math
from collections import Counter
from capstone import Cs, CS_ARCH_X86, CS_MODE_64

def H(b):
    c=Counter(b); n=len(b)
    return -sum((v/n)*math.log2(v/n) for v in c.values()) if b else 0

data=open(sys.argv[1],'rb').read()
pe=pefile.PE(data=data, fast_load=True)
s=pe.sections[-1]
raw=data[s.PointerToRawData:s.PointerToRawData+s.SizeOfRawData]
print("chunk entropies:")
for off in range(0, 0x3000, 0x100):
    print(f"{off:#06x} {H(raw[off:off+0x100]):.4f}")
print("overall first 0x500", H(raw[:0x500]), "rest", H(raw[0x500:]))
# byte histogram of rest
c=Counter(raw[0x500:])
print("rest distinct bytes", len(c), "min/max counts", min(c.values()), max(c.values()), "expected", len(raw[0x500:])/256)
print("most common", c.most_common(5))
# code region: disasm from 0x2cf to 0x520
md=Cs(CS_ARCH_X86, CS_MODE_64); md.detail=True
print("\ndisasm 0x2cf-0x560:")
for ins in md.disasm(raw[0x2cf:0x560], pe.OPTIONAL_HEADER.ImageBase+s.VirtualAddress+0x2cf):
    print(f"{ins.address:#x}: {ins.mnemonic} {ins.op_str}")
print("\nbytes 0x3b0-0x520:")
for i in range(0x3b0,0x520,16):
    print(f"{i:04x}: "+" ".join(f"{b:02x}" for b in raw[i:i+16]))
# check random-like: compressibility
import zlib
print("zlib ratio rest", len(zlib.compress(raw[0x500:],9))/len(raw[0x500:]))
print("zlib ratio first500", len(zlib.compress(raw[:0x500],9))/500)
# find all occurrences of E8/E9 within first 0x1000
