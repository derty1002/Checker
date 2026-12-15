import os, sys, pefile, time
roots = sys.argv[1:]
apis = [b'RegisterHotKey', b'UnregisterHotKey', b'GetAsyncKeyState', b'SetWindowsHookExW', b'ReadProcessMemory', b'CreateThread', b'VirtualProtect', b'VirtualAllocEx', b'WriteProcessMemory', b'GetMessageW']
found = {a.decode(): [] for a in apis}
count=0
t0=time.time()
for root in roots:
    for dp,dn,fn in os.walk(root):
        # skip huge/irrelevant
        if any(x in dp.lower() for x in ['\\winsxs','\\installer','\\assembly','\\driverstore','\\servicing']):
            continue
        for f in fn:
            if not f.lower().endswith('.exe'): continue
            p=os.path.join(dp,f)
            try:
                if os.path.getsize(p) > 30_000_000: continue
                pe=pefile.PE(p, fast_load=True)
                pe.parse_data_directories(directories=[pefile.DIRECTORY_ENTRY['IMAGE_DIRECTORY_ENTRY_IMPORT']])
                names=set()
                if hasattr(pe,'DIRECTORY_ENTRY_IMPORT'):
                    for e in pe.DIRECTORY_ENTRY_IMPORT:
                        for i in e.imports:
                            if i.name: names.add(i.name)
                for a in apis:
                    if a in names and len(found[a.decode()])<12:
                        found[a.decode()].append((p, os.path.getsize(p)))
                count+=1
                pe.close()
            except Exception:
                pass
print("scanned",count,"in",round(time.time()-t0,1),"s")
for k,v in found.items():
    print("\n"+k, len(v))
    for p,s in v: print("  ",s,p)
