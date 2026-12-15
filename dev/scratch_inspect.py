import sys, math, hashlib
import pefile

def entropy(b):
    if not b: return 0.0
    from collections import Counter
    c = Counter(b)
    n = len(b)
    return -sum((v/n)*math.log2(v/n) for v in c.values())

for path in sys.argv[1:]:
    print("="*80)
    print(path)
    data = open(path,'rb').read()
    print("size", len(data), "sha256", hashlib.sha256(data).hexdigest())
    pe = pefile.PE(data=data, fast_load=False)
    print("machine", hex(pe.FILE_HEADER.Machine), "magic", hex(pe.OPTIONAL_HEADER.Magic))
    print("imagebase", hex(pe.OPTIONAL_HEADER.ImageBase), "ep", hex(pe.OPTIONAL_HEADER.AddressOfEntryPoint))
    print("sizeofimage", hex(pe.OPTIONAL_HEADER.SizeOfImage), "sizeofheaders", hex(pe.OPTIONAL_HEADER.SizeOfHeaders))
    print("filechars", hex(pe.FILE_HEADER.Characteristics), "dllchars", hex(pe.OPTIONAL_HEADER.DllCharacteristics))
    print("subsystem", pe.OPTIONAL_HEADER.Subsystem, "timestamp", pe.FILE_HEADER.TimeDateStamp)
    print("num sections", pe.FILE_HEADER.NumberOfSections)
    print("checksum", hex(pe.OPTIONAL_HEADER.CheckSum))
    print("dirs:")
    for i,d in enumerate(pe.OPTIONAL_HEADER.DATA_DIRECTORY):
        if d.VirtualAddress or d.Size:
            print("  ", i, pefile.DIRECTORY_ENTRY.get(i,i), hex(d.VirtualAddress), d.Size)
    print("sections:")
    for s in pe.sections:
        raw = s.get_data()
        print(f"  {s.Name.decode('latin1').rstrip(chr(0))!r:16} va={s.VirtualAddress:#x} vs={s.Misc_VirtualSize:#x} raw={s.PointerToRawData:#x} rs={s.SizeOfRawData:#x} ch={s.Characteristics:#x} ent={entropy(raw):.4f} ptr_ent={entropy(raw[:min(len(raw),65536)]):.4f}")
    ep = pe.OPTIONAL_HEADER.AddressOfEntryPoint
    print("ep section:", pe.get_section_by_rva(ep).Name if pe.get_section_by_rva(ep) else None)
    # overlay
    end = 0
    for s in pe.sections:
        end = max(end, s.PointerToRawData + s.SizeOfRawData)
    print("end of sections", hex(end), "overlay", len(data)-end)
    # imports
    print("imports:")
    if hasattr(pe, 'DIRECTORY_ENTRY_IMPORT'):
        for e in pe.DIRECTORY_ENTRY_IMPORT:
            names = [i.name.decode() if i.name else f"#{i.ordinal}" for i in e.imports]
            print("  ", e.dll.decode(), len(names), names[:15])
    print("exports:", len(pe.DIRECTORY_ENTRY_EXPORT.symbols) if hasattr(pe,'DIRECTORY_ENTRY_EXPORT') else 0)
    print("tls:", hasattr(pe, 'DIRECTORY_ENTRY_TLS'))
    print("debug:", hasattr(pe, 'DIRECTORY_ENTRY_DEBUG'))
    print("relocs:", hasattr(pe, 'DIRECTORY_ENTRY_BASERELOC'))
    print("resources:", hasattr(pe, 'DIRECTORY_ENTRY_RESOURCE'))
    print("version:", getattr(pe, 'VS_VERSIONINFO', None) is not None)
