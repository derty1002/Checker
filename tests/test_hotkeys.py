"""Tests for RegisterHotKey argument recovery and hotkey reporting.

The tests use real Capstone-decoded instruction sequences in synthetic PE
containers.  No analysed executable is ever run, loaded or injected.
"""

from __future__ import annotations

import struct
import sys
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

from analyzer.config import Config  # noqa: E402
from analyzer.control_flow_analyzer import analyze_control_flow  # noqa: E402
from analyzer.disassembler import CAPSTONE_AVAILABLE, Disassembler  # noqa: E402
from analyzer.hotkey_analyzer import analyze_hotkey  # noqa: E402
from analyzer.hotkey_recovery import (  # noqa: E402
    decode_hotkey,
    decode_vk,
    format_hotkey,
    recover_hotkey_args,
)
from analyzer.models import AnalysisResult, ImportEntry, PEInfo, SectionInfo  # noqa: E402
from main import analyze_file  # noqa: E402
from reports.report import (  # noqa: E402
    format_batch_summary,
    format_result_text,
    results_to_payload,
)

ORIGINAL = ROOT / "samples" / "HolyCheck_1_original.exe"
MODIFIED_CANDIDATES = (
    ROOT / "samples" / "HolyCheck_2_modified.exe",
    Path(r"C:\test\exefiles\HolyCheck (2).exe"),
)


def _require_modified() -> Path:
    for candidate in MODIFIED_CANDIDATES:
        if candidate.exists():
            return candidate
    pytest.skip("modified HolyCheck sample is not available")


def _synthetic_pe(code: bytes, *, is_64: bool, imports: int = 0) -> tuple[PEInfo, SectionInfo, int]:
    """Build a one-section PEInfo whose code ends before optional IAT slots."""
    code = bytearray(code)
    slot_base = 0x1000 + len(code)
    data = bytes(code) + b"\x00" * (imports * 8)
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
    entries = [
        ImportEntry("user32.dll", "RegisterHotKey", None, slot_base + index * 8)
        for index in range(imports)
    ]
    pe = PEInfo(
        path="synthetic.exe",
        size=len(data),
        sha256="",
        md5="",
        is_pe=True,
        is_64=is_64,
        image_base=0x400000,
        entry_point=0x1000,
        number_of_sections=1,
        size_of_image=0x2000,
        sections=[section],
        import_entries=entries,
    )
    return pe, section, slot_base


def _disasm(pe: PEInfo, section: SectionInfo, length: int | None = None):
    data = bytes(section.data[:length]) if length is not None else bytes(section.data)
    return Disassembler(pe).disasm(data, 0x1000)


def test_decode_virtual_keys_and_modifiers() -> None:
    assert decode_hotkey(0x4004, 0x52) == "Shift+R"
    assert format_hotkey(0x4004, 0x52) == "Shift + R"
    assert "NOREPEAT" not in format_hotkey(0x4004, 0x52)
    assert decode_vk(0x41) == "A"
    assert decode_vk(0x30) == "0"
    assert decode_vk(0x70) == "F1"
    assert decode_vk(0x87) == "F24"
    assert decode_vk(0x25) == "Left"
    assert decode_vk(0x20) == "Space"
    assert decode_vk(0x0D) == "Enter"
    assert decode_vk(0x1B) == "Escape"
    assert decode_vk(0x09) == "Tab"
    assert decode_vk(0x08) == "Backspace"
    assert decode_vk(0x2E) == "Delete"
    assert decode_vk(0x2D) == "Insert"
    assert decode_vk(0x24) == "Home"
    assert decode_vk(0x23) == "End"
    assert decode_vk(0x21) == "PageUp"
    assert decode_vk(0x22) == "PageDown"
    assert decode_vk(0xE8) == "VK_0xE8"
    assert format_hotkey(None, None) == "Unknown + VK_0x??"
    assert format_hotkey(0x0004, None) == "Shift + VK_0x??"


@pytest.mark.skipif(not CAPSTONE_AVAILABLE, reason="capstone is unavailable")
def test_x64_intermediate_and_arithmetic_recovery() -> None:
    # xor ecx,ecx; mov edx,1; mov eax,0x50; add eax,2;
    # mov r9d,eax; mov r8d,0x4000; or r8d,4; call rax
    code = bytes.fromhex(
        "4831c9 ba01000000 b850000000 83c002 4189c1 41b800400000 4183c804 ffd0"
    )
    pe, section, _ = _synthetic_pe(code, is_64=True)
    instructions = _disasm(pe, section)
    call_index = next(i for i, item in enumerate(instructions) if item.is_call)
    args = recover_hotkey_args(instructions, call_index, pe)
    assert args.arg0.value == 0
    assert args.arg1.value == 1
    assert args.arg2.value == 0x4004
    assert args.arg3.value == 0x52
    assert args.complete


@pytest.mark.skipif(not CAPSTONE_AVAILABLE, reason="capstone is unavailable")
def test_x64_static_data_recovery() -> None:
    code = bytearray(bytes.fromhex("4831c9ba01000000"))
    first = len(code)
    code += b"\x44\x8b\x05\x00\x00\x00\x00"  # mov r8d, [rip+disp]
    second = len(code)
    code += b"\x44\x8b\x0d\x00\x00\x00\x00"  # mov r9d, [rip+disp]
    code += b"\xff\xd0"
    data_offset = 0x40
    struct.pack_into(
        "<i", code, first + 3, 0x1000 + data_offset - (0x1000 + first + 7)
    )
    struct.pack_into(
        "<i", code, second + 3, 0x1000 + data_offset + 4 - (0x1000 + second + 7)
    )
    data = bytes(code) + b"\x00" * (data_offset - len(code))
    data += struct.pack("<II", 0x4004, 0x52)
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
    pe = PEInfo(
        path="synthetic.exe",
        size=len(data),
        sha256="",
        md5="",
        is_pe=True,
        is_64=True,
        image_base=0x400000,
        entry_point=0x1000,
        number_of_sections=1,
        size_of_image=0x2000,
        sections=[section],
    )
    instructions = Disassembler(pe).disasm(data[:0x18], 0x1000)
    call_index = next(i for i, item in enumerate(instructions) if item.is_call)
    args = recover_hotkey_args(instructions, call_index, pe)
    assert args.arg2.value == 0x4004
    assert args.arg3.value == 0x52
    assert args.arg2.kind == "static"


@pytest.mark.skipif(not CAPSTONE_AVAILABLE, reason="capstone is unavailable")
def test_x64_lea_pointer_to_static_data_recovery() -> None:
    code = bytearray(bytes.fromhex("4831c9ba01000000"))
    lea_position = len(code)
    code += b"\x48\x8d\x05\x00\x00\x00\x00"  # lea rax, [rip+disp]
    code += bytes.fromhex("448b00 448b4804")  # mov r8d,[rax]; mov r9d,[rax+4]
    code += b"\xff\xd0"
    data_offset = 0x40
    struct.pack_into(
        "<i",
        code,
        lea_position + 3,
        0x1000 + data_offset - (0x1000 + lea_position + 7),
    )
    data = bytes(code) + b"\x00" * (data_offset - len(code))
    data += struct.pack("<II", 0x4004, 0x52)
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
    pe = PEInfo(
        path="synthetic-lea.exe",
        size=len(data),
        sha256="",
        md5="",
        is_pe=True,
        is_64=True,
        image_base=0x400000,
        entry_point=0x1000,
        number_of_sections=1,
        size_of_image=0x2000,
        sections=[section],
    )
    instructions = Disassembler(pe).disasm(data[:0x1A], 0x1000)
    call_index = next(i for i, item in enumerate(instructions) if item.is_call)
    args = recover_hotkey_args(instructions, call_index, pe)
    assert args.arg2.value == 0x4004
    assert args.arg3.value == 0x52
    assert args.complete


@pytest.mark.skipif(not CAPSTONE_AVAILABLE, reason="capstone is unavailable")
def test_x86_stack_argument_recovery() -> None:
    # push 0x52; push 0x4004; push 1; push 0; call eax
    code = bytes.fromhex("6a52 6804400000 6a01 6a00 ffd0")
    pe, section, _ = _synthetic_pe(code, is_64=False)
    instructions = _disasm(pe, section)
    call_index = next(i for i, item in enumerate(instructions) if item.is_call)
    args = recover_hotkey_args(instructions, call_index, pe)
    assert args.arg0.value == 0
    assert args.arg1.value == 1
    assert args.arg2.value == 0x4004
    assert args.arg3.value == 0x52
    assert args.complete


@pytest.mark.skipif(not CAPSTONE_AVAILABLE, reason="capstone is unavailable")
def test_x86_imported_register_hotkey_is_detected() -> None:
    # push vk; push mods; push id; push hwnd; call [IAT]; ret
    code = bytearray(bytes.fromhex("6a52 6804400000 6a01 6a00"))
    position = len(code)
    code.extend(b"\xff\x15\x00\x00\x00\x00")
    code.append(0xC3)
    slot_rva = 0x1000 + len(code)
    struct.pack_into("<I", code, position + 2, 0x400000 + slot_rva)
    data = bytes(code) + b"\x00" * 4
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
    pe = PEInfo(
        path="synthetic-x86.exe",
        size=len(data),
        sha256="",
        md5="",
        is_pe=True,
        is_64=False,
        image_base=0x400000,
        entry_point=0x1000,
        number_of_sections=1,
        size_of_image=0x2000,
        sections=[section],
        import_entries=[
            ImportEntry("user32.dll", "RegisterHotKey", None, slot_rva)
        ],
    )
    disassembler = Disassembler(pe)
    control_flow = analyze_control_flow(pe, disassembler, code_window=0x4000)
    analysis = analyze_hotkey(pe, disassembler, control_flow)
    assert len(analysis.hotkeys) == 1
    assert analysis.hotkeys[0].combination == "Shift + R"
    assert analysis.hotkeys[0].api_source == "import"
    assert analysis.hotkeys[0].arguments_complete is True


@pytest.mark.skipif(not CAPSTONE_AVAILABLE, reason="capstone is unavailable")
def test_multiple_hotkeys_unknown_vk_and_partial_arguments() -> None:
    code = bytearray()
    call_positions: list[int] = []

    def mov(prefix: bytes, value: int) -> None:
        code.extend(prefix + struct.pack("<I", value))

    def call() -> None:
        position = len(code)
        code.extend(b"\xff\x15\x00\x00\x00\x00")
        call_positions.append(position)

    # Complete: Shift + R
    code.extend(bytes.fromhex("4831c9"))
    mov(b"\xba", 1)
    mov(b"\x41\xb8", 0x4004)
    mov(b"\x41\xb9", 0x52)
    call()
    # Complete but unknown VK name: Ctrl + VK_0xE8
    code.extend(bytes.fromhex("4831c9"))
    mov(b"\xba", 2)
    mov(b"\x41\xb8", 0x4002)
    mov(b"\x41\xb9", 0xE8)
    call()
    # Partial: modifiers and VK are not recoverable.
    code.extend(bytes.fromhex("4831c9"))
    mov(b"\xba", 3)
    call()
    code.extend(b"\xc3")

    slot_base = 0x1000 + len(code)
    for index, position in enumerate(call_positions):
        struct.pack_into(
            "<i",
            code,
            position + 2,
            slot_base + index * 8 - (0x1000 + position + 6),
        )
    data = bytes(code) + b"\x00" * (len(call_positions) * 8)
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
    pe = PEInfo(
        path="synthetic.exe",
        size=len(data),
        sha256="",
        md5="",
        is_pe=True,
        is_64=True,
        image_base=0x400000,
        entry_point=0x1000,
        number_of_sections=1,
        size_of_image=0x2000,
        sections=[section],
        import_entries=[
            ImportEntry(
                "user32.dll", "RegisterHotKey", None, slot_base + index * 8
            )
            for index in range(len(call_positions))
        ],
    )
    disassembler = Disassembler(pe)
    control_flow = analyze_control_flow(pe, disassembler, code_window=0x4000)
    analysis = analyze_hotkey(pe, disassembler, control_flow)
    assert len(analysis.hotkeys) == 3
    assert analysis.hotkeys[0].combination == "Shift + R"
    assert analysis.hotkeys[0].confidence == "MEDIUM"
    assert analysis.hotkeys[1].combination == "Ctrl + VK_0xE8"
    assert analysis.hotkeys[1].confidence == "MEDIUM"
    assert analysis.hotkeys[2].confidence == "LOW"
    assert analysis.hotkeys[2].arguments_complete is False
    assert analysis.hotkeys[2].combination == "Unknown + VK_0x??"


def test_modified_sample_reports_shift_r_and_roundtrips() -> None:
    result = analyze_file(str(_require_modified()), Config())
    assert result.verdict.verdict == "MATCH"
    assert len(result.hotkeys) == 1
    hotkey = result.hotkeys[0]
    assert hotkey.combination == "Shift + R"
    assert hotkey.hotkey_name == "Shift+R"
    assert hotkey.confidence == "HIGH"
    assert hotkey.modifiers == 0x4004
    assert hotkey.virtual_key == 0x52
    assert hotkey.call_rva == 0x14F312
    assert hotkey.api_source == "dynamic_export"
    assert hotkey.arguments_complete is True
    assert hotkey.wm_hotkey_linked is True

    text = format_result_text(result, verbose=True)
    assert "Detected hotkeys:" in text
    assert "[HIGH] Shift + R" in text
    assert "API: RegisterHotKey (dynamic_export)" in text
    assert "Arguments: 4/4 recovered (complete)" in text

    # Hotkeys are visible by default and can be hidden explicitly.
    assert "Shift + R" in format_batch_summary([result])
    assert "Shift + R" not in format_batch_summary([result], show_hotkeys=False)

    payload = results_to_payload([result])
    serialized = payload["results"][0]
    assert serialized["hotkeys"][0]["combination"] == "Shift + R"
    assert serialized["hotkeys"][0]["api_source"] == "dynamic_export"
    assert serialized["hotkeys"][0]["arguments_complete"] is True
    restored = AnalysisResult.from_dict(serialized)
    assert restored.hotkeys[0].combination == "Shift + R"
    assert restored.hotkeys[0].confidence == "HIGH"


def test_original_sample_does_not_invent_hotkey() -> None:
    if not ORIGINAL.exists():
        pytest.skip("original HolyCheck sample is not available")
    result = analyze_file(str(ORIGINAL), Config())
    assert result.verdict.verdict != "MATCH"
    assert result.hotkeys == []
    hotkey_analysis = result.context.hotkey_analysis
    assert hotkey_analysis is not None
    assert hotkey_analysis.hotkeys == []
    assert hotkey_analysis.hotkey_name is None
