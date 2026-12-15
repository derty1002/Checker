import pefile, math, re
from collections import Counter
from capstone import *
from capstone.x86 import *
mod=open('samples/HolyCheck_2_modified.exe','rb').read()
pe=pefile.PE(data=mod, fast_load=True); s=pe.sections[-1]
base=pe.OPTIONAL_HEADER.ImageBase+s.VirtualAddress
raw=mod[s.PointerToRawData:s.PointerToRawData+s.SizeOfRawData]
def H(b):
    c=Counter(b); n=len(b)
    return -sum((v/n)*math.log2(v/n) for v in c.values() if v>0)
# find low entropy regions with 256-byte windows
wins=[]
for off in range(0x1a0000,0x1a3000,0x100):
    e=H(raw[off:off+0x100])
    wins.append((off,e))
print("low entropy windows:")
for off,e in wins:
    if e<7.2: print(f"{off:#08x} {e:.3f}")
# exact code start: disasm backwards? print bytes around 0x1a0a00-0x1a0a30
print("\nbytes 0x1a09f0-0x1a0a40:")
for i in range(0x1a09f0,0x1a0a40,16):
    print(f"{i:06x}: "+" ".join(f"{b:02x}" for b in raw[i:i+16]))
# recursive CFG from 0x1a0a1e
md=Cs(CS_ARCH_X86, CS_MODE_64); md.detail=True
seen=set(); todo=[0x1a0a1e]; insns={}
while todo and len(seen)<20000:
    off=todo.pop()
    if off in seen or off<0 or off>=len(raw): continue
    seen.add(off)
    for ins in md.disasm(raw[off:off+16], base+off, count=1):
        insns[off]=ins
        mn=ins.mnemonic
        if mn in ('jmp','call'):
            for op in ins.operands:
                if op.type==X86_OP_IMM:
                    t=op.imm-base
                    if 0<=t<len(raw): todo.append(t)
        elif mn.startswith('j') or mn in ('je','jne','jb','jae','jbe','ja','jl','jle','jg','jge','js','jns','jo','jno','jp','jnp'):
            for op in ins.operands:
                if op.type==X86_OP_IMM:
                    t=op.imm-base
                    if 0<=t<len(raw): todo.append(t)
        if mn=='ret' or mn=='int3': continue
        todo.append(off+ins.size)
        break
    else:
        pass
addrs=sorted(insns)
print("\nCFG insns",len(insns),"range",hex(addrs[0]),hex(addrs[-1]))
# direct calls outside the island range and rip-relative refs
minoff=min(addrs); maxoff=max(addrs)
calls=Counter(); riprefs=Counter()
for off,ins in insns.items():
    for op in ins.operands:
        if op.type==X86_OP_IMM and ins.mnemonic=='call':
            t=op.imm-base
            if not (minoff<=t<=maxoff): calls[t]+=1
        if op.type==X86_OP_MEM and op.mem.base==X86_REG_RIP:
            t=off+ins.size+op.mem.disp
            riprefs[t]+=1
print("direct calls outside island:")
for t,c in calls.most_common(30):
    print(f"  {t:#x} x{c}  (sec? {pe.get_section_by_rva(t).Name if pe.get_section_by_rva(t) else None})")
print("rip refs outside island (first 40):")
for t,c in sorted(riprefs.items())[:40]:
    print(f"  {t:#x} x{c}  bytes={raw[t:t+32].hex()}  ascii={raw[t:t+32]!r}")
# find ascii strings in island range
print("\nstrings in island range:")
for m in re.finditer(rb'[\x20-\x7e]{5,}', raw[minoff:maxoff+0x100]):
    print(hex(minoff+m.start()), repr(m.group()[:120]))
