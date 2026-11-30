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

## Shared-library hooks

The native suite runs PIE and ET_EXEC fixtures with a new dependency, tests default and explicit symbol versions, checks that the hook and original function produce the expected result and side effect, and verifies x86-64 `COPY` storage. It also checks that missing providers, ambiguous providers, and ABI mismatches preserve an existing output file. Run `native-fixtures` on AArch64 Linux to exercise its native loader and hook stubs. The AArch64 static suite checks call stubs, GOT loads, dynamic imports, symbol versions, and dynamic relocations in both ELF types.

For the supplied x86-64 Git build, entry `0x523a0` is the clone handler. From the project root, with that Git binary at `./git`, build and inspect the logging hook.

```sh
mkdir -p build/git-library-verification
c++ -O2 -fPIC -fno-exceptions -U_FORTIFY_SOURCE -fno-builtin-fprintf \
    -c tests/git-hook.cpp -o build/git-library-verification/hook.o
readelf -W --dyn-syms ./git
readelf -Ws build/git-library-verification/hook.o
build/static-detour --input ./git --target-va 0x523a0 \
    --hook-object build/git-library-verification/hook.o --hook-symbol my_hook \
    --link-library /lib64/libc.so.6 \
    --output build/git-library-verification/git.patched --allow-unwind-overlap
readelf -W --dyn-syms build/git-library-verification/git.patched
```

The input has `__fprintf_chk`. The hook object has undefined `fprintf`, and the patched ELF imports `fprintf@GLIBC_2.2.5`. With no repository named `hoge` in the run directory, invoking the patched binary directly with `clone hoge` prints `[hook] argv: clone hoge`, then the original `fatal: repository 'hoge' does not exist` error. Both binaries exit with status `128`.
