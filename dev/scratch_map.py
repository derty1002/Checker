import pefile, math, zlib
from collections import Counter
mod=open('samples/HolyCheck_2_modified.exe','rb').read()
pe=pefile.PE(data=mod, fast_load=True); s=pe.sections[-1]
raw=mod[s.PointerToRawData:s.PointerToRawData+s.SizeOfRawData]
def H(b):
    c=Counter(b); n=len(b)
    return -sum((v/n)*math.log2(v/n) for v in c.values() if v>0)
step=0x1000
low=[]
for off in range(0,len(raw),step):
    b=raw[off:off+step]
    if not b: break
    e=H(b)
    if e < 7.9:
        low.append((off,e,len(b)))
print("chunks < 7.9:", len(low), "of", (len(raw)+step-1)//step)
for off,e,l in low[:200]:
    print(f"{off:#08x} H={e:.4f} len={l}")
print("... last:")
for off,e,l in low[-20:]:
    print(f"{off:#08x} H={e:.4f} len={l}")
# finer scan around 0x1a0a1e
print("\n4K around 0x1a0000:")
for off in range(0x19f000,0x1a2000,0x400):
    print(f"{off:#08x} H={H(raw[off:off+0x400]):.4f} z={len(zlib.compress(raw[off:off+0x400],9))/0x400:.3f}")
