#!/usr/bin/env python3
"""Build, inspect, and run the native fixtures."""

import argparse
import os
import platform
import re
import shlex
import struct
import subprocess
from pathlib import Path

HERE = Path(__file__).resolve().parent


def run(*args, **kwargs):
    process = subprocess.run(args, text=True, capture_output=True, **kwargs)
    if process.returncode:
        raise RuntimeError(f"{shlex.join(map(str, args))} exited {process.returncode}\n{process.stderr}")
    return process.stdout


def program_headers(path, kind):
    return [line.split() for line in run("readelf", "-Wl", path).splitlines()
            if line.split()[:1] == [kind]]


def inspect(original, output, added=()):
    def needed(path):
        return re.findall(r"Shared library: \[(.*?)\]", run("readelf", "-Wd", path))

    old = program_headers(original, "LOAD")
    new = program_headers(output, "LOAD")
    assert new[:len(old)] == old, (old, new)
    assert ["".join(row[6:-1]) for row in new[len(old):]] == ["RE", "RW"], new
    first_offset, first_va = (int(field, 16) for field in old[0][1:3])
    base = first_va - first_offset
    load_end = max(int(row[2], 16) + int(row[5], 16) for row in old)
    rx_offset, rx_va, _, rx_size = (int(field, 16) for field in new[len(old)][1:5])
    alignment = int(new[len(old)][-1], 16)
    expected_va = (max(load_end, base + original.stat().st_size) + alignment - 1) & -alignment
    assert rx_va == expected_va and rx_offset == expected_va - base, new

    header = run("readelf", "-Wh", output)
    phoff, phentsize, phnum = (int(re.search(rf"{field}:\s+(\d+)", header)[1]) for field in
                              ("Start of program headers", "Size of program headers",
                               "Number of program headers"))
    phdr, = program_headers(output, "PHDR")
    offset, va, _, filesz, memsz = (int(field, 16) for field in phdr[1:6])
    assert offset == phoff == rx_offset and va == base + phoff == rx_va, phdr
    assert filesz == memsz == phentsize * phnum <= rx_size, phdr
    assert needed(output) == needed(original) + list(added)
    assert not any("frida" in name.lower() for name in needed(output))


def patch(cli, original, va, hook, output):
    return [cli, "--input", original, "--target-va", hex(va), "--hook-object", hook,
            "--hook-symbol", "my_hook", "--output", output]


def reject(command, reason, output):
    marker = b"existing output\n"
    output.write_bytes(marker)
    original = Path(command[2])
    old = original.read_bytes()
    process = subprocess.run(command, text=True, capture_output=True)
    assert process.returncode == 1 and re.search(reason, process.stderr), process.stderr
    assert output.read_bytes() == marker
    assert original.read_bytes() == old
    return process.stderr


def verify_unwind_overlap(cli, original, symbols, hook, output, arm):
    flag = "--allow-unwind-overlap"
    entry = symbols["target_unwind"]
    command = patch(cli, original, entry, hook, output)
    stderr = reject(command, "unwind FDE overlaps", output)
    assert "warning:" not in stderr, stderr
    reject([*command, flag, flag], "invalid or repeated option " + flag, output)
    reject([*command, flag, "true"], "invalid or repeated option true", output)

    frames = re.findall(r"^([\da-f]+)\s+[\da-f]+\s+[\da-f]+ FDE .*pc=([\da-f]+)\.\.([\da-f]+)",
                        run("readelf", "-wf", original), re.M)
    fdes = {int(start, 16): (int(offset, 16), int(end, 16)) for offset, start, end in frames}
    fde_offset, fde_end = fdes[entry]
    inspection_end = entry + (4 if arm else 5)
    warning = (f"warning: unwind FDE [{entry:#x}, {fde_end:#x}) overlaps the detour entry "
               f"inspection range [{entry:#x}, {inspection_end:#x})")
    process = subprocess.run([cli, flag, *command[1:]], text=True, capture_output=True)
    assert process.returncode == 0 and warning in process.stderr, process.stderr
    assert "Stack unwinding through hooks or trampolines is unsupported." in process.stderr
    inspect(original, output)
    assert run("readelf", "-x", ".eh_frame", original) == run("readelf", "-x", ".eh_frame", output)

    command = patch(cli, original, symbols["target_rip"], hook, output)
    process = subprocess.run([*command[:3], flag, *command[3:]], text=True, capture_output=True)
    assert process.returncode == 0 and "warning:" not in process.stderr, process.stderr

    tail_offset, _ = fdes[symbols["target_unwind_tail"]]
    assert tail_offset > fde_offset
    frame = re.search(r"\.eh_frame\s+PROGBITS\s+[\da-f]+\s+([\da-f]+)",
                      run("readelf", "-WS", original))
    data = bytearray(original.read_bytes())
    # Corrupt the later FDE's 32-bit CIE reference without changing the ELF layout.
    struct.pack_into("<I", data, int(frame[1], 16) + tail_offset + 4, 0xffffffff)
    corrupt = original.with_name(f"{original.name}-broken-fde")
    corrupt.write_bytes(data)
    corrupt.chmod(0o700)
    error = "invalid unwind FDE CIE reference"
    stderr = reject([*patch(cli, corrupt, entry, hook, output), flag], error, output)
    assert warning in stderr and stderr.index(warning) < stderr.index(error), stderr


def stretch_last_load(original, output, displacement):
    data = bytearray(original.read_bytes())
    phoff = struct.unpack_from("<Q", data, 32)[0]
    size, count = struct.unpack_from("<HH", data, 54)
    loads = [offset for offset in range(phoff, phoff + count * size, size)
             if struct.unpack_from("<I", data, offset)[0] == 1]
    memsz = loads[-1] + 40
    struct.pack_into("<Q", data, memsz, struct.unpack_from("<Q", data, memsz)[0] + displacement)
    output.write_bytes(data)
    output.chmod(0o700)


def verify_library_imports(cli, work, cc, flags, asm, arm):
    source = HERE / "library.c"
    versions = HERE / "library.map"
    soname = "libdetour-fixture.so.1"
    provider = work / soname
    ambiguous = work / "libdetour-alternate.so.1"
    for library in (provider, ambiguous):
        run(*cc, "-O2", "-fPIC", "-shared", source, "-Wl,--version-script=" + str(versions),
            "-Wl,-soname," + library.name, "-o", library)
    unused = work / "libdetour-unused.so.1"
    unused_source = work / "unused.c"
    unused_source.write_text("int unused_fixture_export(void) { return 1; }\n")
    run(*cc, "-fPIC", "-shared", unused_source, "-Wl,-soname," + unused.name, "-o", unused)

    mismatch = work / "wrong-architecture.so"
    data = bytearray(provider.read_bytes())
    struct.pack_into("<H", data, 18, 62 if arm else 183)
    mismatch.write_bytes(data)
    hook = work / "library-hook.o"
    run(*cc, *flags, "-c", HERE / "library-hook.c", "-o", hook)
    type_mismatch = work / "library-type-mismatch.o"
    bad_source = work / "library-type-mismatch.c"
    bad_source.write_text("extern int detour_fixture_data(int);\n"
                          "int my_hook(int x) { return detour_fixture_data(x); }\n")
    run(*cc, *flags, "-c", bad_source, "-o", type_mismatch)

    def target_va(path):
        target, = re.findall(r"^([0-9a-f]+) T target_rip$", run("nm", path), re.M)
        return int(target, 16)

    for pie in (False, True):
        kind = "pie" if pie else "exec"
        original = work / f"imports-{kind}"
        mode = ("-fPIE", "-pie") if pie else ("-fno-pie", "-no-pie")
        hash_style = "-Wl,--hash-style=gnu" if pie else "-Wl,--hash-style=both"
        run(*cc, "-O2", *mode, hash_style, HERE / "driver.c", asm,
            "-Wl,-rpath,$ORIGIN", "-o", original)
        assert "detour_fixture_" not in run("readelf", "--dyn-syms", "-W", original)
        assert run(original, "target_rip", "4").split()[:2] == ["23", "1"]

        output = original.with_suffix(".patched")
        command = patch(cli, original, target_va(original), hook, output)
        reject(command, r"unresolved external symbol.*--link-library", output)
        reject([*command, "--link-library", mismatch], "library ABI differs", output)
        reject([*command, "--link-library", provider, "--link-library", ambiguous],
               "ambiguous providers", output)
        bad = patch(cli, original, target_va(original), type_mismatch, output)
        reject([*bad, "--link-library", provider], "external symbol ABI mismatch", output)
        if not arm:
            indirect_mismatch = work / "library-indirect-type-mismatch.o"
            run(*cc, *flags, "-fno-plt", "-c", bad_source, "-o", indirect_mismatch)
            bad = patch(cli, original, target_va(original), indirect_mismatch, output)
            reject([*bad, "--link-library", provider], "external symbol ABI mismatch", output)
        run(*command, "--link-library", unused, "--link-library", provider, "--link-library", provider)
        inspect(original, output, [soname])
        assert run(output, "target_rip", "4").split()[:2] == ["53", "1"]
        symbols = run("readelf", "--dyn-syms", "-W", output)
        for name in ("detour_fixture_call@FIXTURE_1", "detour_fixture_call@FIXTURE_2",
                     "detour_fixture_data@FIXTURE_2"):
            assert re.search(r"\bUND " + name + r"\b", symbols), symbols
        relocations = run("readelf", "-Wr", output)
        assert re.search(r"GLOB_DAT.*detour_fixture_call@FIXTURE_2", relocations)
        assert re.search(r"GLOB_DAT.*detour_fixture_data@FIXTURE_2", relocations)

        if not arm:
            copy_source = work / "copy-using-driver.c"
            copy_source.write_text(
                "#include <stdio.h>\n"
                "extern int target_rip(int), detour_fixture_data;\n"
                "#ifdef OLD_COPY\n"
                '__asm__(".symver detour_fixture_data,detour_fixture_data@FIXTURE_1");\n'
                "#endif\n"
                "int effects; const int fixture_data = 19;\n"
                "int main(void) {\n"
                "    detour_fixture_data = 11;\n"
                "    int result = target_rip(4);\n"
                '    printf("%d %d %d\\n", result, effects, detour_fixture_data);\n'
                "}\n"
            )
            for old_copy in (False, True):
                version = "FIXTURE_1" if old_copy else "FIXTURE_2"
                copied = work / f"copy-{kind}-{version}"
                define = ["-DOLD_COPY"] if old_copy else []
                run(*cc, "-O2", *mode, *define, copy_source, asm, provider, "-Wl,-rpath,$ORIGIN",
                    "-o", copied)
                relocations = run("readelf", "-Wr", copied)
                assert re.search(r"R_X86_64_COPY.*detour_fixture_data@" + version, relocations)
                assert run(copied).split() == ["23", "1", "11"]
                output = copied.with_suffix(".patched")
                run(*patch(cli, copied, target_va(copied), hook, output), "--link-library", provider)
                inspect(copied, output)
                expected = ["53", "1", "11"] if old_copy else ["61", "1", "12"]
                assert run(output).split() == expected

    print("Native PIE and ET_EXEC shared-library imports, versions, and rejection checks passed")


def native(cli, work):
    architecture = platform.machine()
    assert architecture in ("x86_64", "aarch64")
    arm = architecture == "aarch64"
    asm = HERE / ("arm.S" if arm else "x86.S")
    cc = shlex.split(os.environ.get("CC", "cc"))
    cxx = shlex.split(os.environ.get("CXX", "c++"))
    flags = ["-O2", "-fPIC", "-ffunction-sections", "-fdata-sections",
             "-fno-stack-protector", "-fno-exceptions"]
    hooks = []
    for language, compiler in [("c", cc), ("c++", cxx)]:
        hook = work / f"hook-{language}.o"
        run(*compiler, *flags, "-x", language, "-c", HERE / "hook.c", "-o", hook)
        hooks.append(hook)

    invalid = {}
    for case in ("UNRESOLVED", "ABSOLUTE", "TLS", "INITIALIZER", "OVERFLOW"):
        invalid[case] = work / f"{case}.o"
        run(*cc, *flags, "-D" + case, "-c", HERE / "invalid.c", "-o", invalid[case])
    if not arm:
        got_addend = work / "got-addend.o"
        got_prefix = work / "got-prefix.o"
        run(*cc, "-c", HERE / "x86-got.S", "-o", got_addend)
        run(*cc, "-DSEGMENT_OVERRIDE", "-c", HERE / "x86-got.S", "-o", got_prefix)
    exception = work / "exception.o"
    source = work / "exception.cpp"
    source.write_text('extern "C" int my_hook(int x) { throw x; }\n')
    run(*cxx, "-fPIC", "-c", source, "-o", exception)

    common = [("target_rip", [4]), ("target_branch", [4]), ("target_cond", [4, 0, -3])]
    cases = common + ([("target_adrp", [4]), ("target_literal", [4]),
                       ("target_tbz", [4, 3])] if arm else
                      [("target_call", [4]), ("target_loop", [4, 1, -2])])

    def original_result(target, value):
        if target == "target_cond" and value == 0:
            return 29 if not arm else 29 + value
        if target == "target_loop" and value != 1:
            return 39 + value
        if target == "target_tbz" and value % 2 == 0:
            return 39 + value
        return 19 + value

    inspected = executed = 0
    bases = set()
    for pie in (False, True):
        kind = "pie" if pie else "exec"
        original = work / kind
        run(*cc, "-O2", *("-fPIE", "-pie") if pie else ("-fno-pie", "-no-pie"),
            HERE / "driver.c", asm, "-o", original)
        symbols = {name: int(va, 16) for va, name in
                   re.findall(r"^([0-9a-f]+) T (\w+)$", run("nm", original), re.M)}
        for target, values in cases:
            for value in values:
                answer, effects, actual = run(original, target, str(value)).split()
                assert (int(answer), int(effects)) == (original_result(target, value), 1)
                assert pie or int(actual, 16) == symbols[target]
            for hook in hooks:
                output = work / f"{kind}-{target}-{hook.stem}"
                run(*patch(cli, original, symbols[target], hook, output))
                inspect(original, output)
                inspected += 1
                this_build_bases = set()
                for _ in range(3 if pie else 1):
                    for value in values:
                        answer, effects, actual = run(output, target, str(value)).split()
                        expected = original_result(target, value + 3) + (200 if value < 0 else 100) + 1
                        assert (int(answer), int(effects)) == (expected, 1), (target, value, answer, expected)
                        base = int(actual, 16) - symbols[target]
                        assert base % 4096 == 0 and (pie or base == 0)
                        this_build_bases.add(base)
                        executed += 1
                assert not pie or len(this_build_bases) > 1, this_build_bases
                bases.update(this_build_bases if pie else ())

        bss = work / f"{kind}-large-bss"
        run(*cc, "-O2", "-DLARGE_BSS", *("-fPIE", "-pie") if pie else ("-fno-pie", "-no-pie"),
            HERE / "driver.c", asm, "-o", bss)
        trailing = work / f"{kind}-trailing-data"
        trailer = b"non-loadable trailing data\n" * 10000
        trailing.write_bytes(original.read_bytes() + trailer)
        trailing.chmod(0o700)
        for fixture in (bss, trailing):
            loads = program_headers(fixture, "LOAD")
            base = int(loads[0][2], 16) - int(loads[0][1], 16)
            memory_end = max(int(row[2], 16) + int(row[5], 16) for row in loads)
            assert (memory_end - base > fixture.stat().st_size) == (fixture == bss)
            target, = re.findall(r"^([0-9a-f]+) T target_rip$", run("nm", fixture), re.M)
            patched = fixture.with_suffix(".patched")
            run(*patch(cli, fixture, int(target, 16), hooks[0], patched))
            inspect(fixture, patched)
            if fixture == trailing:
                end = fixture.stat().st_size
                assert patched.read_bytes()[end - len(trailer):end] == trailer
            answer, effects, _ = run(patched, "target_rip", "4").split()
            assert (int(answer), int(effects)) == (127, 1)
            inspected += 1
            executed += 1

        output = work / "preserve-existing"
        target = symbols["target_rip"]
        if not pie:
            absolute = work / "exec-absolute-pointer"
            run(*patch(cli, original, target, invalid["ABSOLUTE"], absolute))
            inspect(original, absolute)
            inspected += 1
            answer, effects, _ = run(absolute, "target_rip", "4").split()
            assert (int(answer), int(effects)) == (23, 1)
            executed += 1
        for case, reason in [
            ("UNRESOLVED", r"R_\w+.*unexpected_external.*unresolved"),
            ("TLS", "TLS"), ("INITIALIZER", "dynamic initialization"),
            ("OVERFLOW", "out of range"),
        ] + ([("ABSOLUTE", r"R_\w+.*detour_original.*absolute")] if pie else []):
            reject(patch(cli, original, target, invalid[case], output), reason, output)
        reject(patch(cli, original, target, exception, output), "exception", output)
        verify_unwind_overlap(cli, original, symbols, hooks[0], output, arm)
        if not arm:
            reject(patch(cli, original, target, got_addend, output),
                   r"R_X86_64_REX_GOTPCRELX.*detour_original.*addend cannot be relaxed", output)
            reject(patch(cli, original, target, got_prefix, output),
                   r"R_X86_64_REX_GOTPCRELX.*detour_original.*prefix cannot be relaxed", output)
            reject(patch(cli, original, symbols["target_middle"], hooks[0], output),
                   "middle of an instruction", output)
        corrupt = work / "truncated"
        corrupt.write_bytes(original.read_bytes()[:96])
        corrupt.chmod(0o700)
        reject(patch(cli, corrupt, target, hooks[0], output), "ELF range outside", output)
        far = work / "far-load"
        stretch_last_load(original, far, 0x08100000 if arm else 0x80010000)
        reject(patch(cli, far, symbols["target_branch"], hooks[0], output),
               "direct branch out of range", output)
        overflow = work / "overflowing-placement"
        last = program_headers(original, "LOAD")[-1]
        last_end = int(last[2], 16) + int(last[5], 16)
        stretch_last_load(original, overflow, (1 << 64) - 1 - last_end)
        reject(patch(cli, overflow, target, hooks[0], output),
               "ELF address or size overflow", output)

        before = original.read_bytes()
        process = subprocess.run(patch(cli, original, target, hooks[0], original),
                                 text=True, capture_output=True)
        assert process.returncode == 1 and "must be separate" in process.stderr
        assert original.read_bytes() == before
        alias = work / ("alias-" + kind)
        if alias.exists():
            alias.unlink()
        os.link(original, alias)
        process = subprocess.run(patch(cli, original, target, hooks[0], alias),
                                 text=True, capture_output=True)
        assert process.returncode == 1 and alias.samefile(original)

    verify_library_imports(cli, work, cc, flags, asm, arm)

    print(f"{architecture} static inspection passed for {inspected} patched ELFs")
    print(f"{architecture} execution passed for {executed} patched invocations "
          f"with {len(bases)} distinct PIE load bases")
    print(f"{architecture} rejection and output-preservation checks passed")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("cli", type=Path)
    parser.add_argument("work", type=Path)
    args = parser.parse_args()
    args.work.mkdir(parents=True, exist_ok=True)
    native(args.cli.resolve(), args.work.resolve())


if __name__ == "__main__":
    main()
