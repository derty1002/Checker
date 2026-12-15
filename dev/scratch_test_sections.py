"""Validate section and entrypoint analyzers on samples and benign files."""
import sys, time
sys.path.insert(0, ".")
from analyzer.pe_parser import parse_pe
from analyzer.disassembler import Disassembler
from analyzer.section_analyzer import analyze_sections
from analyzer.entrypoint_analyzer import analyze_entrypoint

FILES = [
    ("modified", r"samples\HolyCheck_2_modified.exe"),
    ("original", r"samples\HolyCheck_1_original.exe"),
    ("notepad", r"C:\Windows\System32\notepad.exe"),
    ("everything", r"C:\Program Files\Everything 1.5a\Everything64.exe"),
    ("processhacker", r"C:\Program Files\Process Hacker 2\ProcessHacker.exe"),
]

for label, path in FILES:
    try:
        t0 = time.time()
        pe = parse_pe(path)
        dis = Disassembler(pe)
        sec = analyze_sections(pe, disassembler=dis)
        ep = analyze_entrypoint(pe, disassembler=dis)
        dt = time.time() - t0
        print(f"=== {label} ({dt:.2f}s) ===")
        print(f"  sections={len(pe.sections)} ep=0x{pe.entry_point:X} ep_sec={ep.section_name}")
        print(f"  ep_in_last={sec.ep_in_last_section} appended_like={sec.appended_like} score={sec.appended_score:.2f}")
        print(f"  random_filler={sec.random_filler}")
        print(f"  islands={len(sec.hidden_islands)}")
        for isl in sec.hidden_islands:
            print(f"    island off=0x{isl.file_offset:X} rva=0x{isl.rva:X} size={isl.size} ent={isl.entropy:.3f} valid={isl.valid_code} func={isl.function_like}")
        print(f"  loader_prologue={ep.looks_like_loader_prologue}")
        print(f"  findings={[f.id for f in sec.findings] + [f.id for f in ep.findings]}")
        print(f"  notes={sec.notes}")
    except Exception as exc:
        import traceback
        print(f"=== {label} ERROR: {exc} ===")
        traceback.print_exc()
