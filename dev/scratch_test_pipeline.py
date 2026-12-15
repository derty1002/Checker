"""End-to-end pipeline test without report/CLI layers."""
import sys, time, json
sys.path.insert(0, ".")
from analyzer.config import Config
from analyzer.pe_parser import parse_pe
from analyzer.disassembler import Disassembler
from analyzer.section_analyzer import analyze_sections
from analyzer.entrypoint_analyzer import analyze_entrypoint
from analyzer.import_analyzer import analyze_imports
from analyzer.control_flow_analyzer import analyze_control_flow
from analyzer.loader_analyzer import analyze_loader
from analyzer.hotkey_analyzer import analyze_hotkey
from analyzer.signature_analyzer import analyze_signatures
from analyzer.models import AnalysisContext
from detection.rules import collect_evidence
from detection.scoring import compute_score
from detection.verdict import decide

FILES = [
    ("modified", r"samples\HolyCheck_2_modified.exe"),
    ("original", r"samples\HolyCheck_1_original.exe"),
    ("notepad", r"C:\Windows\System32\notepad.exe"),
    ("everything", r"C:\Program Files\Everything 1.5a\Everything64.exe"),
    ("processhacker", r"C:\Program Files\Process Hacker 2\ProcessHacker.exe"),
    ("msinfo32", r"C:\Program Files\Common Files\microsoft shared\MSInfo\msinfo32.exe"),
    ("applemobile", r"C:\Program Files\Common Files\Apple\Mobile Device Support\AppleMobileDeviceService.exe"),
]

cfg = Config()
for label, path in FILES:
    try:
        t0 = time.time()
        pe = parse_pe(path)
        dis = Disassembler(pe)
        ctx = AnalysisContext(pe=pe, config=cfg)
        ctx.section_analysis = analyze_sections(pe, disassembler=dis)
        ctx.entrypoint_analysis = analyze_entrypoint(pe, disassembler=dis)
        ctx.import_analysis = analyze_imports(pe)
        ctx.cfg_analysis = analyze_control_flow(pe, dis, code_window=cfg.code_window,
                                                 max_instructions=cfg.max_cfg_instructions,
                                                 max_blocks=cfg.max_cfg_blocks,
                                                 max_block_bytes=cfg.max_block_bytes)
        ctx.loader_analysis = analyze_loader(pe, dis, ctx.cfg_analysis, ctx.section_analysis, code_window=cfg.code_window)
        ctx.hotkey_analysis = analyze_hotkey(pe, dis, ctx.cfg_analysis, ctx.loader_analysis, ctx.section_analysis)
        ctx.signature_analysis = analyze_signatures(pe)
        ev = collect_evidence(ctx)
        sc = compute_score(ev)
        vr = decide(ctx, sc, cfg)
        dt = time.time() - t0
        la, ha, ca = ctx.loader_analysis, ctx.hotkey_analysis, ctx.cfg_analysis
        print(f"=== {label} ({dt:.2f}s) -> {vr.verdict} score={vr.score:.2f} ===")
        print(f"  loader: peb={la.peb_access} ldr={la.ldr_access} list={la.module_list_walk} hash={la.name_hash_loop} export={la.export_parse} core={la.loader_core} ff25={la.ff25_stub_write} hook={la.exitprocess_hook} island_ref={la.hidden_island_ref} thread={la.create_thread_handoff}")
        print(f"  hotkey: reg={ha.register_hotkey_call} name={ha.hotkey_name} wm={ha.wm_hotkey_compare} loop={ha.message_loop} handler={ha.handler_thread_create} core={ha.hotkey_core}")
        print(f"  cfg: instr={ca.instruction_count} cross={len(ca.cross_section)} restore={len(ca.restore_jumps)} handoff={ca.backward_handoff} target={ca.handoff_target}")
        print(f"  families={ {k: round(v,2) for k,v in sc.family_scores.items()} }")
        print(f"  reasons={vr.reasons}")
    except Exception as exc:
        import traceback
        print(f"=== {label} ERROR: {exc} ===")
        traceback.print_exc()
