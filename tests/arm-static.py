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
    print(f"AArch64 static inspection passed for {2 * len(cases)} patched ELFs")
    print("AArch64 displacement and output-preservation checks passed")
    print("AArch64 execution was not run")


if __name__ == "__main__":
    main()
