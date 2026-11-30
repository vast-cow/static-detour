# Build

Use a little-endian Linux x86-64 or AArch64 host with a C++20 compiler and CMake 3.20 or newer. Select SDKs for the machine that **runs the patch generator**. The generator can read either target architecture.

Download the host archives from the [Frida 17.2.17 release](https://github.com/frida/frida/releases/tag/17.2.17) and the [LIEF 0.17.0 release](https://github.com/lief-project/LIEF/releases/tag/0.17.0).

| Host | Gum archive | LIEF archive |
| --- | --- | --- |
| x86-64 | `frida-gum-devkit-17.2.17-linux-x86_64.tar.xz` | `LIEF-0.17.0-Linux-x86_64.tar.gz` |
| AArch64 | `frida-gum-devkit-17.2.17-linux-arm64.tar.xz` | `LIEF-0.17.0-Linux-aarch64.tar.gz` |

Download into `.deps/` and verify the corresponding SHA-256 values.

```text
f5a998b605db6c6a23eb999adb86399818fbd1671c1d8d1510a991a9c3a41be9  frida-gum-devkit-17.2.17-linux-x86_64.tar.xz
312e26e3c0d7bc7c8b539df2f9a429c3a4f8da356ba82d6c8f4ccbc649063f84  LIEF-0.17.0-Linux-x86_64.tar.gz
39bc49ebbd82da052c15ebaef7f5056099d90d8368d9f339bee5c34a76d80e35  frida-gum-devkit-17.2.17-linux-arm64.tar.xz
5b7a65eb11c983ce2509128f29011eedbe3c01639a8b51ecfa4fea902da823c5  LIEF-0.17.0-Linux-aarch64.tar.gz
```

From the project root, set `gum_archive` and `lief_archive` to the downloaded paths before running these commands.

```sh
mkdir -p .deps/gum-17.2.17 .deps/lief-0.17.0
tar -xJf "$gum_archive" -C .deps/gum-17.2.17
tar -xzf "$lief_archive" --strip-components=1 -C .deps/lief-0.17.0
cmake -S . -B build
cmake --build build
build/static-detour --help
```

The SDKs link statically into the patch generator. The patched ELF retains the input's dynamic dependencies and can add dependencies requested through `--link-library`.
