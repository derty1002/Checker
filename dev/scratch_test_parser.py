from analyzer.pe_parser import parse_pe
for p in ['samples/HolyCheck_1_original.exe','samples/HolyCheck_2_modified.exe','C:/Windows/System32/notepad.exe']:
    pe=parse_pe(p)
    print(p)
    print(' pe',pe.is_pe,'arch',pe.arch,'ep',hex(pe.entry_point),'nsec',pe.number_of_sections,'size',pe.size)
    print(' epsec',pe.entry_point_section.name if pe.entry_point_section else None)
    print(' imports',len(pe.import_entries),'dlls',len(pe.imports),'exports',len(pe.exports),'tls',pe.tls.present,pe.tls.callback_rvas,'clr',pe.has_clr)
    print(' overlay',pe.overlay_offset,pe.overlay_size,'cert',pe.certificate_offset,pe.certificate_size)
    print(' warnings',pe.warnings[:5],'errors',pe.parse_errors)
    for s in pe.sections:
        print('  ',s.name,hex(s.virtual_address),hex(s.virtual_size),hex(s.pointer_to_raw_data),hex(s.size_of_raw_data),hex(s.characteristics),round(s.entropy,4),s.flags_text())
