import sys, pefile, re, math
from capstone import Cs, CS_ARCH_X86, CS_MODE_64
from collections import Counter

path = sys.argv[1]
data = open(path,'rb').read()
pe = pefile.PE(data=data, fast_load=True)
sec = pe.sections[-1]
raw = data[sec.PointerToRawData:sec.PointerToRawData+sec.SizeOfRawData]
print("section", sec.Name, "rawlen", len(raw), "vs", hex(sec.Misc_VirtualSize))
print("first 256 bytes:")
for i in range(0, 256, 16):
    print(f"{i:04x}: " + " ".join(f"{b:02x}" for b in raw[i:i+16]))
md = Cs(CS_ARCH_X86, CS_MODE_64)
md.detail = True
print("\ndisasm first 300 insns from EP:")
n=0
for ins in md.disasm(raw, pe.OPTIONAL_HEADER.ImageBase + pe.OPTIONAL_HEADER.AddressOfEntryPoint):
    print(f"{ins.address:#x}: {ins.mnemonic} {ins.op_str}")
    n+=1
    if n>=300: break

# ASCII/UTF-16 strings
def strings(b, minlen=5):
    out=[]
    for m in re.finditer(rb'[\x20-\x7e]{%d,}' % minlen, b):
        out.append((m.start(), m.group().decode('latin1')))
    return out
print("\nASCII strings in section (first 100):")
ss = strings(raw, 5)
print("count", len(ss))
for off,s in ss[:100]:
    print(hex(off), repr(s[:200]))
print("\nUTF-16 strings:")
ss16=[]
for m in re.finditer(rb'(?:[\x20-\x7e]\x00){4,}', raw):
    ss16.append((m.start(), m.group().decode('utf-16le')))
print("count", len(ss16))
for off,s in ss16[:80]:
    print(hex(off), repr(s[:200]))

print("\nsearch key APIs in whole file:")
for k in [b'CreateThread', b'VirtualProtect', b'LoadLibraryA', b'TerminateProcess', b'RegisterHotKey', b'GetMessageW', b'WaitForSingleObject', b'ExitProcess', b'GetAsyncKeyState', b'UnregisterHotKey', b'PeekMessageW', b'SetWindowsHookExW', b'kernel32', b'user32']:
    idx = data.find(k)
    print(k, hex(idx) if idx>=0 else -1, "in payload" if idx>=sec.PointerToRawData else "")
