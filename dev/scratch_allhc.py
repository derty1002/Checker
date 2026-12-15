import sys, pefile, math, hashlib
from collections import Counter

def H(b):
    c=Counter(b); n=len(b)
    return -sum((v/n)*math.log2(v/n) for v in c if v>0) if b else 0

for path in sys.argv[1:]:
    print("="*70); print(path)
    try:
        data=open(path,'rb').read(); pe=pefile.PE(data=data, fast_load=True)
    except Exception as e:
        print("ERR", e); continue
    print("size",len(data),"sha",hashlib.sha256(data).hexdigest()[:16],"mach",hex(pe.FILE_HEADER.Machine),"ep",hex(pe.OPTIONAL_HEADER.AddressOfEntryPoint),"nsec",pe.FILE_HEADER.NumberOfSections)
    for s in pe.sections:
        raw=data[s.PointerToRawData:s.PointerToRawData+s.SizeOfRawData]
        nm=s.Name.rstrip(b'\0').decode('latin1')
        print(f"  {nm:12} va={s.VirtualAddress:#x} vs={s.Misc_VirtualSize:#x} raw={s.PointerToRawData:#x} rs={s.SizeOfRawData:#x} ch={s.Characteristics:#x} H={H(raw):.4f}")
    ep=pe.OPTIONAL_HEADER.AddressOfEntryPoint
    sec=pe.get_section_by_rva(ep)
    print("  EP sec:", sec.Name if sec else None, "off in sec", hex(ep-sec.VirtualAddress) if sec else None)
    print("  TLS:", hasattr(pe,'DIRECTORY_ENTRY_TLS'), "CLR:", hasattr(pe,'DIRECTORY_ENTRY_COM_DESCRIPTOR'))
    if hasattr(pe,'DIRECTORY_ENTRY_IMPORT'):
        for e in pe.DIRECTORY_ENTRY_IMPORT:
            names=[i.name.decode('latin1') if i.name else '#'+str(i.ordinal) for i in e.imports]
            interesting=[n for n in names if any(k.lower() in n.lower() for k in ['HotKey','Message','Hook','Thread','VirtualProtect','VirtualAlloc','CreateProcess','WriteProcessMemory','ReadProcessMemory','LoadLibrary','GetProcAddress','ExitProcess','TerminateProcess'])]
            if interesting: print("  ",e.dll.decode(),interesting)
    for k in [b'RegisterHotKey',b'WM_HOTKEY',b'GetMessageW',b'gs:[0x60]',b'\x65\x48\x8b\x04\x25\x60\x00\x00\x00']:
        print("   find",k,hex(data.find(k)))
