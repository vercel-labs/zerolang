---
name: zerolang-xplat
description: Author, verify, pack, run, and test OS-free portable zerolang `.hex` cores across linux-x86_64, darwin-aarch64, win32-x86_64, and win32-aarch64 using `zero xplat-*` and sealed `host-abi-v1`. Use only when targeting macOS, Windows, or cross-OS portable cores.
---

# zerolang-xplat

Author **one OS-free `.hex` core per ISA** (`x86_64` or `aarch64`): zero ELF/Mach-O/PE headers, zero raw `syscall`/`svc`, zero OS bytes in user `.hex`. The packer wraps the exact same verified core bytes into a native Linux ELF64 PIE, macOS Apple Silicon Mach-O 64 PIE (ad-hoc Hardened Runtime signed), or Windows PE32+ executable (`win32-x86_64` / `win32-aarch64`).

Exit codes match the stable CLI: `0` pass, `1` refusal/failure, `2` usage error on `stderr`. Pass `--compact` (or `ZERO_OUTPUT=compact`) for minimal single-line JSON.

## Core loop

```sh
zero xplat-abi [--slot <name|index>] [--compact]
zero xplat-verify --isa x86_64|aarch64 --file core.hex --slots host_exit,host_read,host_write [--rodata rodata.bin|--rodata-hex "<hex>"] [--layout xplat-112k-v1|xplat-large-v1] [--cpu-level <level>] [--max-stack-bytes <n>]
zero xplat-pack --target linux-x86_64|linux-aarch64|darwin-aarch64|darwin-x86_64|win32-x86_64|win32-aarch64 --file core.hex --slots host_exit,host_read,host_write --out prog [--rodata rodata.bin] [--layout xplat-112k-v1|xplat-large-v1] [--cpu-level <level>] [--max-stack-bytes <n>] [--codesig-id <ident>] [--receipt receipt.json]
zero xplat-verify-image --target <id> --file core.hex --slots <list> --image prog [--rodata rodata.bin] [--layout <id>] [--cpu-level <level>] [--max-stack-bytes <n>] [--codesig-id <ident>]
zero xplat-run --file core.hex --target <id> [--mode auto|native|emu] --slots <list> [--rodata rodata.bin] [--stdin "hi"] [--arg foo]
zero xplat-test --file core.hex --cases tests/public.json --target <id> --slots <list> [--rodata rodata.bin]
zero xplat-qualify [--catalog catalog] [--id core/adler32] [--compact]
```
Pass `--help` to any `xplat-*` command for its full flag list.

## Portable core rules (enforced statically by `xplat-verify`)

1. **Calling convention:** `core_main` starts at byte offset `0` with `rdi` (`x86_64`) or `x0` (`aarch64`) holding `HostContext *` (read-only after init). Never write to `HostContext`.
2. **Host calls:** Call active slots `0..32` only via direct relative `call` (`x86_64`) or `bl` (`aarch64`) to negative offset `-0x10 * (slot + 1)` (`slot 0` = `-0x10`, `slot 1` = `-0x20`, ..., `slot 32` = `-0x210`). Declare every called slot in `--slots`. Never jump to host slots; never emit `syscall`/`svc`, `std`, or AArch64 `x18`/`w18`.
3. **Write safety & stack:** Every memory store must be statically proved in-bounds of your stack frame (balanced depth, no x86-64 red zone `[rsp - k]`, 16-byte SP alignment on AArch64, `<= 192 KiB` default stack, or opt-in up to `2 MiB` via `--max-stack-bytes` with sequential 4 KiB page-touching stack-probe prologues), `HostContext.scratch_ptr` (`0..scratch_len`, 64 KiB), or a checked `host_mem_alloc` buffer.
4. **Layouts & rodata:** Default `xplat-112k-v1` maps up to 80 KiB code and 16 KiB read-only data at `core_base + 0x14000`. Opt-in `--layout xplat-large-v1` maps up to 256 KiB code and 1 MiB read-only data at `core_base + 0x40000`. Address rodata PC-relatively (`lea reg, [rip + disp]` / `adrp`+`add`).
5. **CPU levels & startup gates:** Pass `--cpu-level x86-64-v2|x86-64-v3|x86-64-v4` on `x86_64` or `--cpu-level armv8.2-a` on `aarch64` to emit pinned startup CPUID/XGETBV, Linux `AT_HWCAP`, or Win32 `IsProcessorFeaturePresent` gates (exit `126` on missing hardware features).
6. **macOS & Windows safety boundary:** Native execution runs **only** verified cores (`write_safety: "proved-in-bounds"`). `--unverified` is refused natively on macOS and Windows; use `--mode emu` for unverified AArch64 exploration. Darwin `--codesig-id` accepts reverse-DNS identifiers up to 255 UTF-8 bytes with dynamically sized `LC_CODE_SIGNATURE`.
7. **Same bytes across OSes:** Use the exact same `core.hex` (`core_sha256`) and rodata (`rodata_sha256`) for `linux-x86_64` + `darwin-x86_64` + `win32-x86_64`, and for `linux-aarch64` + `darwin-aarch64` + `win32-aarch64`.

## Foreign Mach-O inspection and patching (macOS)

For existing thin or Universal/Fat Mach-O 64-bit binaries (`darwin-x86_64`, `darwin-aarch64`), pass `--arch arm64|x86_64` to select a Fat slice and explicit `--ad-hoc-resign` on `macho-patch-check` to strip any prior signature and emit a fresh `CS_ADHOC` SuperBlob:

```sh
zero verify-macho --macho path/to/binary [--arch arm64|x86_64] [--allow-syscalls write] [--require-code-signature]
zero symbols --macho path/to/binary [--arch arm64|x86_64] [--match <substring>]
zero macho-patch-check --macho path/to/binary [--arch arm64|x86_64] --symbol <name> --abi aapcs64 --signature u64-to-u64 --replacement-hex "..." [--ad-hoc-resign] --out patched.bin
```

## Reference

Read [references/host-abi.md](references/host-abi.md) (or run `zero xplat-abi`) for the full 33-slot table, `HostContext` byte offsets, pinned `host_open` flags, `HostStat`/`HostPollEvent` wire layouts, and canonical negated errno values.

For interactive desktop, audio, file-dialog, and GPU applications (`host-abi-app-v1` slots `33..46`, `host-abi-gpu-v1` slots `47..50`, `zero xplat-app-{pack,verify-image,run}`, and `pnpm run build:app-templates`), read `skills/zerolang-apps/SKILL.md`.
