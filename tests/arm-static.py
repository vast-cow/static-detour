#!/usr/bin/env python3
"""Verify AArch64 ELF output with hand-encoded fixtures and host readelf."""

import argparse
import struct
from pathlib import Path

from verify import inspect, patch, reject, run

EH = struct.Struct("<16sHHIQQQIHHHHHH")
PH = struct.Struct("<IIQQQQQQ")
SH = struct.Struct("<IIQQQQIIQQ")
SYM = struct.Struct("<IBBHQQ")
RELA = struct.Struct("<QQq")
DYN = struct.Struct("<qQ")
IDENT = b"\x7fELF\x02\x01\x01" + bytes(9)
NOP = 0xd503201f
BTI = 0xd503245f
RET = 0xd65f03c0
ENTRY = 0x1040
DATA = 0x2000
BRANCH = 0x1080


def put(blob, offset, data):
    if len(blob) < offset:
        blob.extend(bytes(offset - len(blob)))
    blob[offset:offset + len(data)] = data


def words(*values):
    return struct.pack("<" + "I" * len(values), *values)


def instruction(blob, offset):
    return struct.unpack_from("<I", blob, offset)[0]


def signed(value, bits):
    return value - (1 << bits) if value >> (bits - 1) else value


def immediate(word, shift, bits):
    return signed((word >> shift) & ((1 << bits) - 1), bits) * 4


def adr_word(register, value, page=False):
    imm = value & 0x1fffff
    return (0x90000000 if page else 0x10000000) | (imm & 3) << 29 | (imm >> 2) << 5 | register


def adr_value(word):
    return signed(((word >> 5) & 0x7ffff) * 4 + ((word >> 29) & 3), 21)


def header(blob, kind, entry, programs, sections):
    names = bytearray(b"\0")
    entries = [bytes(SH.size)]
    for name, values in sections:
        entries.append(SH.pack(len(names), *values))
        names.extend(name.encode() + b"\0")
    name_offset = len(blob)
    entries.append(SH.pack(len(names), 3, 0, 0, name_offset, len(names) + 10, 0, 0, 1, 0))
    blob.extend(names + b".shstrtab\0")
    while len(blob) % 8:
        blob.append(0)
    shoff = len(blob)
    blob.extend(b"".join(entries))
    put(blob, 0, EH.pack(IDENT, kind, 183, 1, entry, EH.size if programs else 0, shoff, 0,
                         EH.size, PH.size if programs else 0, len(programs),
                         SH.size, len(entries), len(entries) - 1))
    for i, program in enumerate(programs):
        put(blob, EH.size + i * PH.size, PH.pack(*program))
    return blob


def app(path, pie, displaced, landing=False, far=False):
    base = 0 if pie else 0x400000
    blob = bytearray()
    # A freestanding _start exits through the Linux AArch64 syscall ABI.
    put(blob, 0x1000, words(0xd2800000, 0xd2800ba8, 0xd4000001))
    put(blob, ENTRY, words(*([BTI] if landing else []), displaced, NOP, RET))
    put(blob, BRANCH, words(RET))
    put(blob, DATA, words(19))
    rx_end = DATA + 4
    programs = [(1, 5, 0, base, base, rx_end, rx_end, 0x10000)]
    sections = [
        (".text", (1, 6, base + 0x1000, 0x1000, BRANCH + 4 - 0x1000, 0, 0, 4, 0)),
        (".rodata", (1, 2, base + DATA, DATA, 4, 0, 0, 4, 0)),
    ]
    if pie:
        data_offset = 0x10000
        dynamic = DYN.pack(0x6ffffffb, 0x08000000) + DYN.pack(0, 0)
        put(blob, data_offset, dynamic)
        programs.extend([
            (1, 6, data_offset, data_offset, data_offset, len(dynamic), len(dynamic), 0x10000),
            (2, 6, data_offset, data_offset, data_offset, len(dynamic), len(dynamic), 8),
        ])
        sections.append((".dynamic", (6, 3, data_offset, data_offset, len(dynamic), 0, 0, 8, 16)))
    if far:
        # A sparse read-only mapping moves the append position outside ADR range.
        programs.append((1, 4, 0, base + 0x200000, base + 0x200000, 1, 1, 0x10000))
    path.write_bytes(header(blob, 3 if pie else 2, base + 0x1000, programs, sections))
    path.chmod(0o700)
    return base


def hook(path):
    blob = bytearray()
    text = EH.size
    data = text + 12
    symbols = data + 4
    strings = b"\0my_hook\0detour_original\0"
    syms = b"".join([bytes(SYM.size), SYM.pack(0, 3, 0, 2, 0, 0),
                     SYM.pack(1, 0x12, 0, 1, 0, 12), SYM.pack(9, 0x10, 0, 0, 0, 0)])
    string_offset = symbols + len(syms)
    relocations = (string_offset + len(strings) + 7) & -8
    relas = b"".join(RELA.pack(offset, (symbol << 32) | kind, 0) for offset, symbol, kind in
                     [(0, 1, 275), (4, 1, 277), (8, 3, 282)])
    put(blob, text, words(0x90000001, 0x91000021, 0x14000000))
    put(blob, data, words(3))
    put(blob, symbols, syms)
    put(blob, string_offset, strings)
    put(blob, relocations, relas)
    sections = [
        (".text", (1, 6, 0, text, 12, 0, 0, 4, 0)),
        (".data", (1, 3, 0, data, 4, 0, 0, 4, 0)),
        (".symtab", (2, 0, 0, symbols, len(syms), 4, 2, 8, SYM.size)),
        (".strtab", (3, 0, 0, string_offset, len(strings), 0, 0, 1, 0)),
        (".rela.text", (4, 0x40, 0, relocations, len(relas), 3, 1, 8, RELA.size)),
    ]
    path.write_bytes(header(blob, 1, 0, [], sections))


def branch_to(contents, file_offset, pc):
    word = instruction(contents, file_offset)
    assert word & 0x7c000000 == 0x14000000, hex(word)
    return pc + immediate(word, 0, 26)


def check_case(cli, work, hook_path, pie, name, form, template, target, landing=False):
    original = work / f"{'pie' if pie else 'exec'}-{name}"
    output = original.with_suffix(".patched")
    patch_offset = ENTRY + 4 * landing
    delta = target - patch_offset
    if form == "adr":
        word = adr_word(1, delta)
    elif form == "adrp":
        word = adr_word(1, (target >> 12) - (patch_offset >> 12), True)
    elif form == "direct":
        word = template | ((delta // 4) & 0x3ffffff)
    else:
        bits = 14 if form == "test" else 19
        word = template | (((delta // 4) & ((1 << bits) - 1)) << 5)
    base = app(original, pie, word, landing)
    run(*patch(cli, original, base + ENTRY, hook_path, output))
    inspect(original, output)

    result = output.read_bytes()
    elf = EH.unpack_from(result)
    rx, rw = (PH.unpack_from(result, elf[5] + (elf[10] - tail) * PH.size) for tail in [2, 1])
    assert rx[:2] == (1, 5) and rw[:2] == (1, 6)
    assert instruction(result, rw[2]) == 3
    trampoline_offset = (elf[10] * PH.size + 15) & -16
    trampoline = rx[3] + trampoline_offset
    hook_va = branch_to(result, patch_offset, base + patch_offset)
    assert hook_va == trampoline + 128
    hook_offset = rx[2] + hook_va - rx[3]
    adrp, add, jump = (instruction(result, hook_offset + n) for n in [0, 4, 8])
    assert (hook_va & -4096) + adr_value(adrp) * 4096 + ((add >> 10) & 4095) == rw[3]
    assert jump >> 26 == 5 and branch_to(result, hook_offset + 8, hook_va + 8) == trampoline

    cursor = rx[2] + trampoline_offset
    pc = trampoline
    if landing:
        assert instruction(result, ENTRY) == instruction(result, cursor) == BTI
        cursor += 4
        pc += 4
    moved = instruction(result, cursor)
    expected = base + target
    if form == "adr":
        assert pc + adr_value(moved) == expected and moved & 31 == 1
    elif form == "adrp":
        assert (pc & -4096) + adr_value(moved) * 4096 == expected & -4096
    elif form == "direct":
        assert (moved >> 26) == (word >> 26)
        if target == ENTRY:
            expected = trampoline
        assert branch_to(result, cursor, pc) == expected
    elif form == "literal":
        assert pc + immediate(moved, 5, 19) == expected
        assert moved & 0xff00001f == template
    else:
        assert immediate(moved, 5, 14 if form == "test" else 19) == 8
        assert (moved ^ word) & (1 if name == "b.cond" else (1 << 24))
        assert branch_to(result, cursor + 4, pc + 4) == expected
        cursor += 4
        pc += 4
    assert branch_to(result, cursor + 4, pc + 4) == base + patch_offset + 4


def dynamic_fixture(path, pie, library):
    base = 0 if pie or library else 0x400000
    blob = bytearray()
    put(blob, ENTRY, words(NOP, NOP, RET))
    sections = [(".text", (1, 6, base + ENTRY, ENTRY, 12, 0, 0, 4, 0))]
    programs = []

    def section(name, kind, offset, data, link=0, info=0, alignment=8, entsize=0, flags=2):
        sections.append((name, (kind, flags, base + offset, offset, len(data),
                                link, info, alignment, entsize)))
        put(blob, offset, data)

    soname = b"libarm-fixture.so.1"
    strings = b"\0" + soname + b"\0arm_call\0arm_data\0ARM_1\0" if library else b"\0"
    symbols = bytes(SYM.size)
    if library:
        symbols += SYM.pack(strings.index(b"arm_call"), 0x12, 0, 1, base + ENTRY, 12)
        symbols += SYM.pack(strings.index(b"arm_data"), 0x11, 0, 6, base + DATA, 4)
    section(".dynstr", 3, 0x500, strings, alignment=1)
    section(".dynsym", 11, 0x600, symbols, link=2, info=1, entsize=SYM.size)
    hash_words = (1, 3, 1, 0, 2, 0) if library else (1, 1, 0, 0)
    section(".hash", 5, 0x700, words(*hash_words), link=3, alignment=4, entsize=4)
    tags = [(4, base + 0x700), (5, base + 0x500), (6, base + 0x600),
            (10, len(strings)), (11, SYM.size)]
    if library:
        section(".gnu.version", 0x6fffffff, 0x800, struct.pack("<3H", 0, 2, 2),
                link=3, alignment=2, entsize=2)
        section(".data", 1, DATA, words(7), flags=3)
        verdef = struct.pack("<HHHHIIII", 1, 0, 2, 1, 0x467321, 20, 0,
                             strings.index(b"ARM_1")) + words(0)
        section(".gnu.version_d", 0x6ffffffd, 0x900, verdef, link=2, info=1, alignment=4)
        tags += [(14, 1), (0x6ffffff0, base + 0x800), (0x6ffffffc, base + 0x900),
                 (0x6ffffffd, 1)]
    else:
        interpreter = b"/lib/ld-linux-aarch64.so.1\0"
        section(".interp", 1, 0x400, interpreter, alignment=1)
        programs.append((3, 4, 0x400, base + 0x400, base + 0x400, len(interpreter),
                         len(interpreter), 1))
        if pie:
            tags.append((0x6ffffffb, 0x08000000))
    dynamic = b"".join(DYN.pack(*tag) for tag in [*tags, (0, 0)])
    dynamic_offset = 0x10000
    section(".dynamic", 6, dynamic_offset, dynamic, link=2, entsize=DYN.size, flags=3)
    programs.extend([
        (1, 5, 0, base, base, 0x3000, 0x3000, 0x10000),
        (1, 6, dynamic_offset, base + dynamic_offset, base + dynamic_offset,
         len(dynamic), len(dynamic), 0x10000),
        (2, 6, dynamic_offset, base + dynamic_offset, base + dynamic_offset,
         len(dynamic), len(dynamic), 8),
    ])
    path.write_bytes(header(blob, 3 if pie or library else 2, 0 if library else base + ENTRY,
                            programs, sections))
    path.chmod(0o700)
    return base


def dynamic_hook(path):
    blob = bytearray()
    strings = b"\0my_hook\0arm_call\0arm_data\0detour_original\0"
    symbols = b"".join([bytes(SYM.size), SYM.pack(1, 0x12, 0, 1, 0, 16),
                        *[SYM.pack(strings.index(name), 0x10, 0, 0, 0, 0)
                          for name in (b"arm_call", b"arm_data", b"detour_original")]])
    relas = b"".join(RELA.pack(offset, index << 32 | kind, 0) for offset, index, kind in
                     [(0, 2, 283), (4, 3, 311), (8, 3, 312), (12, 4, 282)])
    sections = []
    for name, kind, offset, content, flags, link, info, alignment, size in [
        (".text", 1, 0x80, words(0x94000000, 0x90000001, 0xf9400021, 0x14000000), 6, 0, 0, 4, 0),
        (".symtab", 2, 0x100, symbols, 0, 3, 1, 8, SYM.size),
        (".strtab", 3, 0x200, strings, 0, 0, 0, 1, 0),
        (".rela.text", 4, 0x300, relas, 0x40, 2, 1, 8, RELA.size),
    ]:
        put(blob, offset, content)
        sections.append((name, (kind, flags, 0, offset, len(content), link, info, alignment, size)))
    path.write_bytes(header(blob, 1, 0, [], sections))


def check_dynamic_imports(cli, work):
    library = work / "libarm-fixture.so.1"
    dynamic_fixture(library, True, True)
    hook_path = work / "dynamic-hook.o"
    dynamic_hook(hook_path)
    for pie in (False, True):
        original = work / ("imports-pie" if pie else "imports-exec")
        base = dynamic_fixture(original, pie, False)
        output = original.with_suffix(".patched")
        command = patch(cli, original, base + ENTRY, hook_path, output)
        reject(command, "unresolved external symbol", output)
        run(*command, "--link-library", library)
        inspect(original, output, [library.name])
        symbols = run("readelf", "-W", "--dyn-syms", output)
        assert "FUNC    GLOBAL DEFAULT  UND arm_call@ARM_1" in symbols
        assert "OBJECT  GLOBAL DEFAULT  UND arm_data@ARM_1" in symbols
        result = output.read_bytes()
        elf = EH.unpack_from(result)
        rx, rw = (PH.unpack_from(result, elf[5] + (elf[10] - tail) * PH.size) for tail in [2, 1])

        def offset(va):
            assert rx[3] <= va < rx[3] + rx[5]
            return rx[2] + va - rx[3]

        def slot(pc, adrp, ldr, register):
            assert adrp & 0x9f00001f == 0x90000000 | register
            assert ldr & 0xffc003ff == 0xf9400000 | (register << 5) | register
            return (pc & -4096) + adr_value(adrp) * 4096 + ((ldr >> 10) & 4095) * 8

        hook_va = branch_to(result, ENTRY, base + ENTRY)
        assert instruction(result, offset(hook_va)) >> 26 == 0x25
        stub = branch_to(result, offset(hook_va), hook_va)
        adrp, ldr, br = (instruction(result, offset(stub) + i) for i in [0, 4, 8])
        assert br == 0xd61f0200
        function_slot = slot(stub, adrp, ldr, 16)
        adrp, ldr = (instruction(result, offset(hook_va) + i) for i in [4, 8])
        data_slot = slot(hook_va + 4, adrp, ldr, 1)
        trampoline = rx[3] + ((elf[10] * PH.size + 15) & -16)
        assert branch_to(result, offset(hook_va) + 12, hook_va + 12) == trampoline
        assert function_slot != data_slot
        relocations = run("readelf", "-Wr", output)
        for va, name in [(function_slot, "arm_call"), (data_slot, "arm_data")]:
            assert rw[3] <= va < rw[3] + rw[5]
            entry, = [line.split() for line in relocations.splitlines() if name + "@ARM_1" in line]
            assert int(entry[0], 16) == va and entry[2] == "R_AARCH64_GLOB_DAT"
        # The original dynamic table has exactly one terminating entry and no spare tags.
        dynamic, = [PH.unpack_from(result, elf[5] + i * PH.size) for i in range(elf[10])
                    if PH.unpack_from(result, elf[5] + i * PH.size)[0] == 2]
        assert rw[3] <= dynamic[3] < rw[3] + rw[5]
    print("AArch64 PIE and ET_EXEC call stubs, GOT instructions, versions, and dynamic relocations passed")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("cli", type=Path)
    parser.add_argument("work", type=Path)
    args = parser.parse_args()
    cli = args.cli.resolve()
    work = args.work.resolve()
    work.mkdir(parents=True, exist_ok=True)
    hook_path = work / "hook.o"
    hook(hook_path)
    cases = [
        ("adr-bti", "adr", 0, DATA, True),
        ("adrp", "adrp", 0, DATA),
        ("ldr", "literal", 0x18000001, DATA),
        ("ldrsw", "literal", 0x98000001, DATA),
        ("ldr-simd", "literal", 0x1c000001, DATA),
        ("prfm", "literal", 0xd8000001, DATA),
        ("b", "direct", 0x14000000, BRANCH),
        ("b-internal", "direct", 0x14000000, ENTRY),
        ("bl", "direct", 0x94000000, BRANCH),
        ("b.cond", "cond", 0x54000000, BRANCH),
        ("cbz", "cond", 0x34000000, BRANCH),
        ("tbz", "test", 0x36000000, BRANCH),
    ]
    for pie in (False, True):
        for case in cases:
            check_case(cli, work, hook_path, pie, *case)
        original = work / f"far-{pie}"
        base = app(original, pie, adr_word(1, DATA - ENTRY), far=True)
        output = work / "existing"
        reject(patch(cli, original, base + ENTRY, hook_path, output), "displacement out of range", output)
        reject(patch(cli, original, base + ENTRY + 2, hook_path, output), "not instruction-aligned", output)
    check_dynamic_imports(cli, work)
    print(f"AArch64 static inspection passed for {2 * len(cases)} patched ELFs")
    print("AArch64 displacement and output-preservation checks passed")
    print("AArch64 execution was not run")


if __name__ == "__main__":
    main()
