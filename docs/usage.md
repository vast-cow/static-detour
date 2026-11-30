# Hook and target requirements

Select the target's function entry using a link-time VA from a symbol table or disassembly. For example, `nm -n app` can show the address of an unstripped function.

A hook uses the target's calling convention and full signature. This example shows a C++ hook for an `int(int)` target.

```cpp
extern "C" int detour_original(int);

extern "C" int my_hook(int value) {
    return detour_original(value + 3) + 100;
}
```

```sh
c++ -O2 -fPIC -fno-exceptions -c hook.cpp -o hook.o
```

In C, use the same declarations with normal C linkage. The hook object uses the input architecture and may define helpers, constants, and writable static data. The reserved external symbol `detour_original` refers to the trampoline. Use local or hidden symbols for internal definitions to avoid unnecessary GOT references. Hook TLS, dynamic initialization, and exception propagation are unsupported. The tool omits ordinary hook unwind tables.

The entry must be in a file-backed executable section. By default, the tool rejects any unwind FDE that covers the entry or its displaced instructions. If you control the target build, a dedicated assembly function without CFI or a translation unit built with `-fno-exceptions -fno-asynchronous-unwind-tables -fno-unwind-tables` can supply an entry without unwind coverage. A function must have no alternate entry points into the displaced instructions, including indirect entries the tool cannot discover. Displaced code and its callees must be independent of the original instruction and return-address values.

Specify `--allow-unwind-overlap` once, without a value, anywhere in the option list to continue when a valid `.eh_frame` FDE overlaps the entry inspection range.

```sh
static-detour --input app --target-va 0x1234 --allow-unwind-overlap \
              --hook-object hook.o --hook-symbol my_hook --output app.patched
```

Each overlap warning shows the FDE and entry inspection address ranges. The tool still validates the remaining unwind records and the ELF. It uses existing FDEs as-is and generates no unwind information for relocated instructions. Stack unwinding through hooks or trampolines is unsupported.

## Calling shared libraries

For a dynamically linked PIE or ET_EXEC, supply the shared object that exports each external symbol used by the hook. Repeat `--link-library FILE` for multiple providers. Supply a provider explicitly even when the input already has that dependency. Pass the ELF shared library itself, such as `libc.so.6`.

```sh
static-detour --input app --target-va 0x1234 \
              --hook-object hook.o --hook-symbol my_hook \
              --link-library /lib64/libc.so.6 --output app.patched
```

The hook stays embedded in the executable. At startup, the system loader resolves the hook's imports using the runtime library search path, SONAMEs, and required symbol versions. The tool appends the SONAMEs of newly used libraries to `DT_NEEDED` in binding order. A plain reference selects the provider's default version. An explicitly versioned reference such as `symbol@VERSION` selects that version. Provider ambiguity, unsupported relocations, and detectable ELF or symbol ABI mismatches cause the patch to fail before publishing it. The hook must still declare external functions and objects with the correct types.

Both architectures support PIC calls and GOT references to functions and data, as well as aligned 64-bit address initializers in writable hook sections. If the input has a matching `COPY` relocation, the hook uses that storage. The linker extends the dynamic symbol, version, and relocation tables as needed. It retains the original dynamic segment location when its table fits and moves the loader's table into the new RW load when it needs more space.

## Layout and relocation

The generator places a replacement program header table, trampoline, and hook code in a new RX load, with a separate RW load for writable hook sections. Hook constants share the RX load. Existing load mappings retain their file offsets, virtual addresses, and permissions. The new table starts after the end of the input file and after the existing load segments in memory. Its virtual address equals its file offset plus the first load's virtual address minus that load's file offset. The output file may need extra padding depending on this placement, the required alignment, and the size of `.bss`. Layouts can be rejected if the new placement puts a direct branch or PC-relative data reference out of range.

LIEF reads and cross-checks the ELF header and load mappings. For each displaced instruction, the pinned Gum relocator decodes bytes in a real buffer and the generator separately decodes at the original ELF VA with Gum's Capstone. The generator checks Gum's output for instructions it can copy unchanged. PC-relative instructions receive checked encodings at the destination VA because Gum's runtime rewrites may use scratch registers or embed absolute addresses. Direct branches stay PC-relative. The generator re-decodes individual instructions and checks their targets before and after writing. [LIEF ELF API](https://lief.re/doc/latest/formats/elf/index.html), [pinned Gum x86 relocator](https://github.com/frida/frida-gum/blob/5eec9b2e92189c9c5673346fa32aa3175a773b6e/gum/arch-x86/gumx86relocator.c), [pinned Gum AArch64 relocator](https://github.com/frida/frida-gum/blob/5eec9b2e92189c9c5673346fa32aa3175a773b6e/gum/arch-arm64/gumarm64relocator.c)

Supported hook relocations include x86-64 PC32, PLT32, PC64 and same-size 64-bit GOT load relaxation, plus fixed absolute 64, 32 and 32S fields for ET_EXEC. AArch64 supports PREL16/32/64, ADR and ADRP, ADD and load/store low-12 fields, literal loads and direct branch fields, plus ABS16/32/64 for ET_EXEC. Fixed absolute address relocations to hook-local symbols in a PIE are rejected. AArch64 implicit PAC landing instructions at entry are rejected. Existing ENDBR64 and explicit BTI landing instructions are preserved.

Use a separate output path. The generator writes and reopens a temporary sibling file and publishes it by rename after verification.
