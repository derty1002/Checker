"""Generate benign extra-section test samples from notepad.exe."""
import struct
import sys
from pathlib import Path

import pefile


def align(value: int, alignment: int) -> int:
    return (value + alignment - 1) & ~(alignment - 1)


def add_section(src: str, dst: str, *, name: str, payload: bytes, rwx: bool,
                set_entry: bool) -> None:
    data = bytearray(Path(src).read_bytes())
    pe = pefile.PE(data=bytes(data), fast_load=True)
    e_lfanew = struct.unpack_from("<I", data, 0x3C)[0]
    coff = e_lfanew + 4
    num_sections = struct.unpack_from("<H", data, coff + 2)[0]
    opt_size = struct.unpack_from("<H", data, coff + 16)[0]
    opt = coff + 20
    section_alignment = struct.unpack_from("<I", data, opt + 32)[0]
    file_alignment = struct.unpack_from("<I", data, opt + 36)[0]
    size_of_image = struct.unpack_from("<I", data, opt + 56)[0]
    size_of_headers = struct.unpack_from("<I", data, opt + 60)[0]
    entry = struct.unpack_from("<I", data, opt + 16)[0]

    last = pe.sections[-1]
    new_va = align(last.VirtualAddress + max(last.Misc_VirtualSize, last.SizeOfRawData),
                   section_alignment)
    last_raw_end = max(s.PointerToRawData + s.SizeOfRawData for s in pe.sections)
    new_raw = align(last_raw_end, file_alignment)
    raw_size = align(len(payload), file_alignment)
    virtual_size = len(payload)

    header_offset = opt + opt_size + num_sections * 40
    if header_offset + 40 > size_of_headers:
        raise SystemExit("no room for another section header")

    name_bytes = name.encode("ascii")[:8].ljust(8, b"\x00")
    characteristics = 0x60000020 if not rwx else 0xE0000020
    struct.pack_into("<8sIIIIIIHHI", data, header_offset,
                     name_bytes, virtual_size, new_va, raw_size, new_raw,
                     0, 0, 0, 0, characteristics)

    # New SizeOfImage and NumberOfSections.
    struct.pack_into("<I", data, opt + 56, align(new_va + virtual_size, section_alignment))
    struct.pack_into("<H", data, coff + 2, num_sections + 1)

    # Pad to the new raw offset, then append the payload.
    if len(data) < new_raw:
        data.extend(b"\x00" * (new_raw - len(data)))
    data.extend(payload)
    if len(data) < new_raw + raw_size:
        data.extend(b"\x00" * (new_raw + raw_size - len(data)))

    if set_entry:
        struct.pack_into("<I", data, opt + 16, new_va)

    Path(dst).write_bytes(bytes(data))
    print(f"{dst}: sections={num_sections + 1} new_va=0x{new_va:X} "
          f"new_raw=0x{new_raw:X} ep=0x{(new_va if set_entry else entry):X}")


def benign_code() -> bytes:
    # push rbp; mov rbp, rsp; xor eax, eax; pop rbp; ret
    return bytes.fromhex("554889e531c05dc3") + b"\x90" * 32


def wrapper_stub(original_ep: int, stub_va: int) -> bytes:
    regs = ["rax", "rbx", "rcx", "rdx", "rsi", "rdi", "rbp",
            "r8", "r9", "r10", "r11", "r12", "r13", "r14", "r15"]
    push = {"rax": 0x50, "rbx": 0x53, "rcx": 0x51, "rdx": 0x52, "rsi": 0x56,
            "rdi": 0x57, "rbp": 0x55, "r8": 0x50, "r9": 0x51, "r10": 0x52,
            "r11": 0x53, "r12": 0x54, "r13": 0x55, "r14": 0x56, "r15": 0x57}
    # Use real REX prefixes for the extended registers.
    push_bytes = {
        "rax": b"\x50", "rbx": b"\x53", "rcx": b"\x51", "rdx": b"\x52",
        "rsi": b"\x56", "rdi": b"\x57", "rbp": b"\x55",
        "r8": b"\x41\x50", "r9": b"\x41\x51", "r10": b"\x41\x52",
        "r11": b"\x41\x53", "r12": b"\x41\x54", "r13": b"\x41\x55",
        "r14": b"\x41\x56", "r15": b"\x41\x57",
    }
    pop_bytes = {
        "rax": b"\x58", "rbx": b"\x5b", "rcx": b"\x59", "rdx": b"\x5a",
        "rsi": b"\x5e", "rdi": b"\x5f", "rbp": b"\x5d",
        "r8": b"\x41\x58", "r9": b"\x41\x59", "r10": b"\x41\x5a",
        "r11": b"\x41\x5b", "r12": b"\x41\x5c", "r13": b"\x41\x5d",
        "r14": b"\x41\x5e", "r15": b"\x41\x5f",
    }
    code = b"\x9c"  # pushfq
    for reg in regs:
        code += push_bytes[reg]
    for reg in reversed(regs):
        code += pop_bytes[reg]
    code += b"\x9d"  # popfq
    # jmp rel32 to the original entry point.
    jmp_at = stub_va + len(code)
    rel = original_ep - (jmp_at + 5)
    code += b"\xe9" + struct.pack("<i", rel)
    return code + b"\x90" * 16


def main() -> None:
    src = "corpus/normal_notepad.exe"
    add_section(src, "corpus/extrasection_rx.exe", name=".extra",
                payload=benign_code(), rwx=False, set_entry=False)
    add_section(src, "corpus/extrasection_rwx.exe", name=".extra",
                payload=benign_code(), rwx=True, set_entry=False)

    pe = pefile.PE(src, fast_load=True)
    original_ep = pe.OPTIONAL_HEADER.AddressOfEntryPoint
    section_alignment = pe.OPTIONAL_HEADER.SectionAlignment
    last = pe.sections[-1]
    new_va = align(last.VirtualAddress + max(last.Misc_VirtualSize, last.SizeOfRawData),
                   section_alignment)
    stub = wrapper_stub(original_ep, new_va)
    add_section(src, "corpus/wrapper_benign.exe", name=".wrap",
                payload=stub, rwx=False, set_entry=True)


if __name__ == "__main__":
    main()
