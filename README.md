# static-detour

Patch a function entry in a little-endian Linux x86-64 or AArch64 ELF executable with a self-contained PIC hook. The patched ELF runs as a standalone program.

Build with CMake and the [pinned SDKs](docs/build.md).

```sh
build/static-detour --input app --target-va 0x1234 \
  --hook-object hook.o --hook-symbol my_hook --output app.patched
```

Use the function's link-time virtual address, including for PIE. See [hook and target requirements](docs/usage.md) and [verification](docs/verification.md).
