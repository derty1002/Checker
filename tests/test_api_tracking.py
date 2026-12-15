"""Tests for the universal static API-origin tracker.

The code below is assembled into synthetic PE containers and decoded with
Capstone.  The analysed executable is never run, loaded or injected.
"""

from __future__ import annotations

import struct
import sys
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

from analyzer.api_analyzer import ApiAnalysis, analyze_apis  # noqa: E402
from analyzer.config import Config  # noqa: E402
from analyzer.control_flow_analyzer import analyze_control_flow  # noqa: E402
from analyzer.disassembler import CAPSTONE_AVAILABLE, Disassembler  # noqa: E402
from analyzer.hotkey_analyzer import (  # noqa: E402
    _rich_hotkey_confirmed,
    analyze_hotkey,
)
from analyzer.models import HotkeyInfo, ImportEntry, PEInfo, SectionInfo  # noqa: E402
from detection.rules import collect_evidence  # noqa: E402
from main import analyze_file  # noqa: E402

pytestmark = pytest.mark.skipif(
    not CAPSTONE_AVAILABLE, reason="capstone is unavailable"
)


def _pe(data: bytes, imports: list[ImportEntry], *, is_64: bool = True) -> PEInfo:
    section = SectionInfo(
        index=0,
        name=".text",
        raw_name=b".text",
        virtual_address=0x1000,
        virtual_size=len(data),
        pointer_to_raw_data=0,
        size_of_raw_data=len(data),
        characteristics=0x60000020,
        entropy=0.0,
        data=data,
    )
    return PEInfo(
        path="synthetic-api.exe",
        size=len(data),
        sha256="",
        md5="",
        is_pe=True,
        is_64=is_64,
        image_base=0x400000,
        entry_point=0x1000,
        number_of_sections=1,
        size_of_image=0x3000,
        sections=[section],
        import_entries=imports,
    )


def _analyze(pe: PEInfo):
    disassembler = Disassembler(pe)
    control_flow = analyze_control_flow(pe, disassembler, code_window=0x4000)
    return analyze_apis(pe, disassembler, control_flow), control_flow


def _iat_import(slot: int, name: str = "RegisterHotKey") -> list[ImportEntry]:
    return [ImportEntry("user32.dll", name, None, slot)]


def _pad(code: bytes, size: int) -> bytearray:
    data = bytearray(code)
    data.extend(b"\x00" * (size - len(data)))
    return data


def test_import_iat_lookup_accepts_virtual_addresses() -> None:
    pe = _pe(
        b"\x00" * 0x10,
        [ImportEntry("user32.dll", "RegisterHotKey", None, 0x401040)],
    )
    assert 0x1040 in pe.import_iat_rvas()
    assert pe.import_iat_rvas()[0x1040].name == "RegisterHotKey"


def test_direct_iat_call_is_resolved() -> None:
    slot = 0x1040
    code = b"\xff\x15" + struct.pack("<i", slot - (0x1000 + 6)) + b"\xc3"
    data = _pad(code, 0x1048)
    analysis, _ = _analyze(_pe(bytes(data), _iat_import(slot)))

    assert len(analysis.calls) == 1
    record = analysis.calls[0]
    assert record.call_rva == 0x1000
    assert record.call_type == "import_iat"
    assert record.api_name == "RegisterHotKey"
    assert record.resolved is True
    assert record.method == "static_import_iat"
    assert record.module == "user32.dll"
    assert record.slot_rva == slot
    assert analysis.dynamic_names == []


def test_api_analysis_json_roundtrip() -> None:
    slot = 0x1040
    code = b"\xff\x15" + struct.pack("<i", slot - (0x1000 + 6)) + b"\xc3"
    data = _pad(code, 0x1048)
    analysis, _ = _analyze(_pe(bytes(data), _iat_import(slot)))

    restored = ApiAnalysis.from_dict(analysis.to_dict())
    assert restored.available is True
    assert restored.resolved_names == ["RegisterHotKey"]
    assert restored.call_at(0x1000) is not None
    assert restored.call_at(0x1000).api_name == "RegisterHotKey"
    assert restored.call_at(0x1000).call_type == "import_iat"


def test_register_indirect_call_is_resolved() -> None:
    slot = 0x1040
    disp = slot - (0x1000 + 7)
    code = (
        b"\x48\x8b\x05"
        + struct.pack("<i", disp)
        + b"\xff\xd0"
        + b"\xc3"
    )
    data = _pad(code, 0x1048)
    analysis, _ = _analyze(_pe(bytes(data), _iat_import(slot)))

    record = next(item for item in analysis.calls if item.call_rva == 0x1007)
    assert record.call_type == "indirect_register"
    assert record.register == "rax"
    assert record.api_name == "RegisterHotKey"
    assert record.method == "static_import_iat"
    assert record.resolved is True


def test_memory_indirect_call_is_resolved() -> None:
    slot = 0x1040
    disp = slot - (0x1000 + 7)
    code = (
        b"\x48\x8b\x05"
        + struct.pack("<i", disp)
        + b"\x50"              # push rax
        + b"\xff\x14\x24"      # call qword ptr [rsp]
        + b"\xc3"
    )
    data = _pad(code, 0x1048)
    analysis, _ = _analyze(_pe(bytes(data), _iat_import(slot)))

    record = next(item for item in analysis.calls if item.call_rva == 0x1008)
    assert record.call_type == "indirect_memory"
    assert record.api_name == "RegisterHotKey"
    assert record.resolved is True


def test_overwritten_register_is_not_invented() -> None:
    slot = 0x1040
    disp = slot - (0x1000 + 7)
    code = (
        b"\x48\x8b\x05"
        + struct.pack("<i", disp)
        + b"\x48\x31\xc0"      # xor rax, rax
        + b"\xff\xd0"
        + b"\xc3"
    )
    data = _pad(code, 0x1048)
    analysis, _ = _analyze(_pe(bytes(data), _iat_import(slot)))

    record = next(item for item in analysis.calls if item.call_rva == 0x100A)
    assert record.api_name is None
    assert record.resolved is False
    assert record.method == "unresolved_indirect"


def test_join_drops_an_api_pointer_that_is_not_common_to_both_paths() -> None:
    slot = 0x1040
    disp = slot - (0x1000 + 7)
    code = bytearray(
        b"\x48\x8b\x05" + struct.pack("<i", disp)  # 0x1000 mov rax,[IAT]
    )
    code += b"\x48\x85\xc0"                       # 0x1007 test rax,rax
    branch = len(code)
    code += b"\x74\x03"                           # 0x100A je +3
    code += b"\x48\x31\xc0"                       # 0x100C xor rax,rax
    call_position = 0x1000 + len(code)
    code += b"\xff\xd0"                           # call rax
    code += b"\xc3"
    assert call_position == 0x100F
    assert code[branch + 1] == 3
    data = _pad(bytes(code), 0x1048)
    analysis, _ = _analyze(_pe(bytes(data), _iat_import(slot)))

    record = next(item for item in analysis.calls if item.call_rva == 0x100F)
    assert record.api_name is None
    assert record.resolved is False


def test_stack_xor_string_resolves_getprocaddress_and_registerhotkey() -> None:
    """Recover a decrypted GetProcAddress name and the indirect call."""

    enc_rva = 0x1100
    iat_slot = 0x1080
    enc = bytes(byte ^ 0x09 for byte in b"RegisterHotKey")

    code = bytearray()
    code += b"\x48\x83\xec\x40"                   # 0x1000 sub rsp,0x40

    lea_position = 0x1000 + len(code)
    source_disp = enc_rva - (lea_position + 7)
    code += b"\x48\x8d\x35" + struct.pack("<i", source_disp)  # lea rsi,[rip+enc]
    code += b"\x48\x8d\x7c\x24\x20"               # lea rdi,[rsp+0x20]
    code += b"\xb9" + struct.pack("<I", len(enc)) # mov ecx,14
    code += b"\xb2\x09"                           # mov dl,9

    loop_rva = 0x1000 + len(code)
    code += b"\x8a\x06"                           # mov al,[rsi]
    code += b"\x30\xd0"                           # xor al,dl
    code += b"\x88\x07"                           # mov [rdi],al
    code += b"\x48\xff\xc6"                       # inc rsi
    code += b"\x48\xff\xc7"                       # inc rdi
    code += b"\xff\xc9"                           # dec ecx
    jump_position = 0x1000 + len(code)
    code += b"\x75" + bytes([(loop_rva - (jump_position + 2)) & 0xFF])

    code += b"\x48\x8d\x54\x24\x20"               # lea rdx,[rsp+0x20]
    code += b"\x31\xc9"                           # xor ecx,ecx
    call_position = 0x1000 + len(code)
    slot_disp = iat_slot - (call_position + 6)
    code += b"\xff\x15" + struct.pack("<i", slot_disp)  # call [rip+IAT]
    code += b"\x49\x89\xc7"                       # mov r15,rax
    code += b"\x31\xc9"                           # xor ecx,ecx
    code += b"\xba\x01\x00\x00\x00"               # mov edx,1
    code += b"\x41\xb8\x01\x40\x00\x00"           # mov r8d,0x4001
    code += b"\x41\xb9\x4a\x00\x00\x00"           # mov r9d,0x4A
    call_r15 = 0x1000 + len(code)
    code += b"\x41\xff\xd7"                       # call r15
    code += b"\xc3"

    data = _pad(bytes(code), 0x1180)
    data[enc_rva - 0x1000:enc_rva - 0x1000 + len(enc)] = enc
    pe = _pe(bytes(data), _iat_import(iat_slot, "GetProcAddress"))
    analysis, control_flow = _analyze(pe)

    getproc = next(
        item for item in analysis.calls if item.call_rva == call_position
    )
    assert getproc.api_name == "GetProcAddress"
    assert getproc.arguments.get("api_string") == "RegisterHotKey"
    assert getproc.arguments.get("resolution_method") == "stack_xor_loop"

    dynamic = next(item for item in analysis.calls if item.call_rva == call_r15)
    assert dynamic.api_name == "RegisterHotKey"
    assert dynamic.call_type == "indirect_register"
    assert dynamic.method == "getprocaddress"
    assert dynamic.string_rva == enc_rva
    assert dynamic.arguments_complete is True
    assert analysis.dynamic_names == ["RegisterHotKey"]

    # The hotkey analyser consumes the tracker's identity, not a hard-coded
    # register or a sample-specific exception.
    disassembler = Disassembler(pe)
    hotkey = analyze_hotkey(
        pe,
        disassembler,
        control_flow,
        api_analysis=analysis,
    )
    assert len(hotkey.hotkeys) == 1
    item = hotkey.hotkeys[0]
    assert item.combination == "Alt + J"
    assert item.api_source == "dynamic_export"
    assert item.modifiers == 0x4001
    assert item.virtual_key == 0x4A
    assert item.arguments_complete is True
    # Without the WM_HOTKEY comparison/message loop the tracked record is
    # reported but must not be promoted into scored hotkey evidence.
    assert hotkey.resolved_hotkey_call is False
    assert hotkey.hotkey_core is False


def _rich(
    *,
    source: str = "dynamic_export",
    resolved: bool = True,
    confidence: str = "HIGH",
    linked: bool = True,
    loop: bool = True,
    modifiers: int | None = 0x4001,
    vk: int | None = 0x4A,
) -> HotkeyInfo:
    return HotkeyInfo(
        combination="Alt + J",
        confidence=confidence,
        api="RegisterHotKey",
        api_source=source,
        api_resolution={
            "name": "RegisterHotKey",
            "source": source,
            "resolved": resolved,
            "method": "getprocaddress",
            "details": {"method": "getprocaddress"},
        },
        modifiers=modifiers,
        virtual_key=vk,
        wm_hotkey_linked=linked,
        message_loop=loop,
    )


def test_rich_hotkey_gate_rejects_legitimate_and_unlinked_shapes() -> None:
    # Resolved dynamic export linked to WM_HOTKEY + message loop is accepted.
    assert _rich_hotkey_confirmed(_rich()) is True
    # A plain static import of RegisterHotKey is reported but not promoted.
    assert _rich_hotkey_confirmed(_rich(source="import")) is False
    # Unresolved/heuristic identity is never promoted.
    assert _rich_hotkey_confirmed(_rich(resolved=False)) is False
    assert _rich_hotkey_confirmed(_rich(source="heuristic")) is False
    # Without the WM_HOTKEY/message-loop context it is not a hotkey chain.
    assert _rich_hotkey_confirmed(_rich(linked=False)) is False
    assert _rich_hotkey_confirmed(_rich(loop=False)) is False
    # Incomplete combination arguments lower confidence and are rejected.
    assert _rich_hotkey_confirmed(_rich(confidence="MEDIUM")) is False
    assert _rich_hotkey_confirmed(_rich(modifiers=None)) is False
    assert _rich_hotkey_confirmed(_rich(vk=None)) is False


def test_pathsparser_sample_matches_without_duplicate_evidence() -> None:
    sample = Path(r"C:\test\exefiles\PathsParser.exe")
    if not sample.exists():
        pytest.skip("PathsParser.exe is not available")
    result = analyze_file(str(sample), Config(use_cache=False))
    assert result.verdict.verdict == "MATCH"
    assert result.verdict.score >= 6.0
    families = result.verdict.score_breakdown
    assert families["loader_core"] >= 2.0
    assert families["hotkey_core"] >= 2.0
    assert families["handoff"] >= 1.0

    context = result.context
    loader = context.loader_analysis
    hotkey = context.hotkey_analysis
    assert loader is not None and hotkey is not None
    assert loader.exitprocess_hook is True
    assert loader.ff25_stub_write is True
    assert loader.create_thread_handoff is True
    assert loader.runtime_loader_resolution is True
    assert loader.dynamic_code_memory is True
    assert hotkey.register_hotkey_call is False
    assert hotkey.resolved_hotkey_call is True
    assert hotkey.handler_thread_create is True
    assert hotkey.hotkey_name == "Alt+J"

    assert len(result.hotkeys) == 1
    item = result.hotkeys[0]
    assert item.combination == "Alt + J"
    assert item.api_source == "dynamic_export"
    assert item.confidence == "HIGH"
    assert item.modifiers == 0x4001
    assert item.virtual_key == 0x4A
    assert item.arguments_complete is True
    assert item.call_rva == 0x29B27B

    # Each logical evidence item is counted exactly once.
    ids = [e.finding_id for e in collect_evidence(context) if e.finding_id]
    for expected in (
        "HOTKEY_REGISTER",
        "HOTKEY_WM_HOTKEY",
        "HOTKEY_MESSAGE_LOOP",
        "HOTKEY_HANDLER_THREAD",
        "LOADER_FF25_HOOK",
        "LOADER_CODE_MEMORY",
        "LOADER_THREAD_HANDOFF",
        "CFG_BACKWARD_HANDOFF",
        "CFG_RESTORE_AND_JUMP",
        "SEC_EP_IN_LATER_CODE",
    ):
        assert ids.count(expected) == 1, expected
    # The dynamic RegisterHotKey resolution is owned by hotkey_core, not
    # double-counted by a second import-family rule.
    assert "IMP_DYNAMIC_HOTKEY" not in ids
