# Verification

Run the fixtures with Python 3.9 or newer, binutils (`nm` and `readelf`), and native C and C++ compilers.

```sh
cmake -S . -B build
cmake --build build
ctest --test-dir build -V
```

The native suite builds and runs assembly targets as ET_EXEC and PIE with C and C++ hook objects. It checks baseline results, changed arguments and return values, exactly one original side effect per invocation, and observed PIE load bases. The AArch64 static suite uses hand-encoded ELF fixtures and checks relocated instruction fields independently on the build host. Run it separately with `ctest --test-dir build -V -R aarch64-static-fixtures`.

## Results on Rocky Linux 9.8, x86-64

| Architecture | Static inspection | Execution |
| --- | --- | --- |
| x86-64 | Passed for 21 patched ELFs | Passed for 73 patched invocations, with 54 distinct PIE load bases |
| AArch64 | Passed for 24 patched ELFs | Deferred at the user's request |

`readelf` confirmed that every fixture retained its existing load mappings and `DT_NEEDED` entries, added separate RX and RW loads, and had no Frida dependency. The x86-64 assembly fixtures exercised RIP-relative data, branches to relocated instruction boundaries, conditional branches, calls, and loop branches. AArch64 static fixtures covered ADR, ADRP, scalar and SIMD literal loads, literal prefetch, B, BL, B.cond, CBZ, TBZ, and BTI preservation. Native AArch64 assembly fixtures are included for an execution run on an AArch64 Linux host.

Rejection cases covered corrupted ELF input, unresolved symbols, fixed absolute PIE relocations, unsupported x86-64 GOT addends and prefixes, TLS, dynamic initialization, exceptions, overlapping unwind coverage, a direct branch into the middle of an x86-64 instruction, out-of-range displacements, and a misaligned AArch64 entry. The cases with an existing output preserved its bytes.
