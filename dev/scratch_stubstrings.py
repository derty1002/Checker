import re
mod=open('samples/HolyCheck_2_modified.exe','rb').read()
pe_off=0x149200
stub=mod[pe_off:pe_off+0x459]
print("stub len", hex(len(stub)))
print("strings in stub:")
for m in re.finditer(rb'[\x20-\x7e]{3,}', stub):
    print(f"  off=0x{m.start():X} {m.group()!r}")
print("\nnon-zero data slots 0x3c0-0x459:")
for i in range(0x3b0, 0x459, 16):
    print(f"  {i:04x}: "+" ".join(f"{b:02x}" for b in stub[i:i+16]))
