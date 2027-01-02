# `host-abi-v1` Reference

Run `zero xplat-abi` (or `xplat-abi --slot <name|index>`) to print live offsets and constants from the binary.

## `HostContext` layout (read-only, passed in `rdi` / `x0`)

| Offset | Field | Type | Description |
| --- | --- | --- | --- |
| `+0` | `abi_version` | `u32` | `1` |
| `+4` | `flags` | `u32` | Host feature flags (`0` in v1) |
| `+8` | `argc` | `u64` | Argument count (`>= 1`) |
| `+16` | `argv_ptr` | `u64` | Pointer to `argc` NUL-terminated UTF-8 string pointers |
| `+24` | `envc` | `u64` | Environment count |
| `+32` | `envp_ptr` | `u64` | Pointer to `envc` `KEY=VAL` UTF-8 string pointers |
| `+40` | `scratch_ptr` | `u64` | Base of writable 64 KiB core scratch buffer |
| `+48` | `scratch_len` | `u64` | `65536` (`0x10000`) |
| `+56` | `reserved` | `u64` | Reserved (`0` in v1) |

## Relative VM maps (`xplat-112k-v1` and `xplat-large-v1`)

- Host jump table: `core_base - 0x400 .. core_base - 0x10` (64 slots × 16 B; slots `0..32` active, `33..63` trap)
- `xplat-112k-v1` (default): `core_code` up to `0x14000` (80 KiB), `core_rodata` at `core_base + 0x14000` up to `0x4000` (16 KiB, read-only)
- `xplat-large-v1` (opt-in via `--layout xplat-large-v1`): `core_code` up to `0x40000` (256 KiB), `core_rodata` at `core_base + 0x40000` up to `0x100000` (1 MiB, read-only)
- `scratch`: `HostContext.scratch_ptr` (64 KiB RW; always read from `[ctx + 40]`)

## Active host slots (`0..32`)

Arguments use `rdi, rsi, rdx, rcx, r8` (`x86_64`) or `x0, x1, x2, x3, x4` (`aarch64`). Return value is in `rax` / `x0` (`>= 0` on success, negated Linux errno on failure). Host calls clobber all caller-saved GPRs, flags, and vector regs (`xmm`/`ymm`/`zmm`/`k` on x86-64; `v0..v7`, `v16..v31`, upper 64 bits of `v8..v15` on AArch64).

| Slot | Offset | Name | Signature |
| --- | --- | --- | --- |
| `0` | `-0x10` | `host_exit` | `(code: i32) -> !` |
| `1` | `-0x20` | `host_read` | `(h: u32, buf: ptr_w, len: u64) -> i64` |
| `2` | `-0x30` | `host_write` | `(h: u32, buf: ptr_r, len: u64) -> i64` |
| `3` | `-0x40` | `host_close` | `(h: u32) -> i64` |
| `4` | `-0x50` | `host_mem_alloc` | `(len: u64) -> ptr\|-errno` |
| `5` | `-0x60` | `host_mem_free` | `(ptr: u64, len: u64) -> i64` |
| `6` | `-0x70` | `host_clock_mono_ns` | `() -> u64` |
| `7` | `-0x80` | `host_clock_wall_ns` | `() -> u64` |
| `8` | `-0x90` | `host_sleep_ns` | `(ns: u64) -> i64` |
| `9` | `-0xA0` | `host_get_random` | `(buf: ptr_w, len: u64) -> i64` |
| `10` | `-0xB0` | `host_sys_info` | `(out: ptr_w, len: u64) -> i64` |
| `11` | `-0xC0` | `host_user_name` | `(out: ptr_w, len: u64) -> i64` |
| `12` | `-0xD0` | `host_open` | `(path: ptr_r, plen: u64, flags: u32, mode: u32) -> h\|-errno` |
| `13` | `-0xE0` | `host_stat` | `(path: ptr_r, plen: u64, out: ptr_w, follow: u32) -> i64` |
| `14` | `-0xF0` | `host_fstat` | `(h: u32, out: ptr_w) -> i64` |
| `15` | `-0x100` | `host_dir_open` | `(path: ptr_r, plen: u64) -> dir_h\|-errno` |
| `16` | `-0x110` | `host_dir_read` | `(dir_h: u32, out: ptr_w, len: u64) -> i64` |
| `17` | `-0x120` | `host_dir_close` | `(dir_h: u32) -> i64` |
| `18` | `-0x130` | `host_mkdir` | `(path: ptr_r, plen: u64, mode: u32) -> i64` |
| `19` | `-0x140` | `host_unlink` | `(path: ptr_r, plen: u64, flags: u32) -> i64` (`flags=1` rmdir) |
| `20` | `-0x150` | `host_rename` | `(old: ptr_r, ol: u64, nw: ptr_r, nl: u64) -> i64` |
| `21` | `-0x160` | `host_link` | `(old: ptr_r, ol: u64, nw: ptr_r, nl: u64, sym: u32) -> i64` |
| `22` | `-0x170` | `host_utimes` | `(path: ptr_r, plen: u64, atime_ns: i64, mtime_ns: i64) -> i64` |
| `23` | `-0x180` | `host_getcwd` | `(out: ptr_w, len: u64) -> i64` |
| `24` | `-0x190` | `host_chmod` | `(path: ptr_r, plen: u64, mode: u32) -> i64` |
| `25` | `-0x1A0` | `host_seek` | `(h: u32, off: i64, whence: u32) -> i64` (`0=SET, 1=CUR, 2=END`) |
| `26` | `-0x1B0` | `host_tcp_listen` | `(ipv4_ptr: ptr_r, port: u32, backlog: u32) -> sock_h\|-errno` |
| `27` | `-0x1C0` | `host_tcp_accept` | `(listen_h: u32) -> sock_h\|-errno` (non-blocking) |
| `28` | `-0x1D0` | `host_tcp_connect` | `(ipv4_ptr: ptr_r, port: u32) -> sock_h\|-errno` |
| `29` | `-0x1E0` | `host_tcp_shutdown` | `(sock_h: u32, how: u32) -> i64` (`0=RD, 1=WR, 2=RDWR`) |
| `30` | `-0x1F0` | `host_poll_create` | `() -> poll_h\|-errno` |
| `31` | `-0x200` | `host_poll_ctl` | `(ph: u32, op: u32, h: u32, events: u32, tag: u32) -> i64` (`op: 1=ADD, 2=DEL, 3=MOD`) |
| `32` | `-0x210` | `host_poll_wait` | `(ph: u32, out: ptr_w, max: u32, timeout_ms: i32) -> i64` |

## Pinned wire constants

- **Stdio handles:** `0=stdin`, `1=stdout`, `2=stderr`.
- **`host_open` flags:** `0x0001 RDONLY`, `0x0002 WRONLY`, `0x0003 RDWR`, `0x0010 CREAT`, `0x0020 TRUNC`, `0x0040 APPEND`, `0x0080 EXCL`, `0x0100 NOFOLLOW`.
- **`HostStat` (48 B):** `+0 size:i64`, `+8 mode:u32`, `+12 file_type:u32` (`4=dir, 8=file, 10=symlink`), `+16 mtime_sec:i64`, `+24 mtime_nsec:i64`, `+32 atime_sec:i64`, `+40 atime_nsec:i64`.
- **`HostPollEvent` (16 B):** `+0 tag:u32`, `+4 events:u32` (`1=IN, 4=OUT, 8=ERR, 16=HUP`), `+8 reserved:u64`.
- **Canonical negated errno:** `-2 ENOENT`, `-4 EINTR`, `-9 EBADF`, `-11 EAGAIN`, `-12 ENOMEM`, `-13 EACCES`, `-17 EEXIST`, `-20 ENOTDIR`, `-21 EISDIR`, `-22 EINVAL`, `-24 EMFILE`, `-32 EPIPE`, `-34 ERANGE`, `-36 ENAMETOOLONG`, `-38 ENOSYS`, `-39 ENOTEMPTY`, `-98 EADDRINUSE`, `-104 ECONNRESET`, `-110 ETIMEDOUT`, `-111 ECONNREFUSED`.

## Write-safety proof patterns (for `xplat-verify`)

- **Base pointers:** Load `scratch_ptr` from `[ctx + 40]` into a callee-saved register (`rbx`/`r12..r15` on x86-64; `x19..x28` on AArch64). Never store through a caller-saved register reloaded from memory without re-proving its region.
- **Indexed scratch stores & `ptr_w` host calls (`host_read`, `host_poll_wait`, etc.):** Keep the base register at `scratch` (or `scratch + const_off`), bound any dynamic offset/index with an explicit unsigned guard (`and idx, 0x3fff` or `cmp idx, N; jae`) immediately before `lea ptr, [scratch + idx]` / `add ptr, scratch, idx`, and pass a constant or bounded length so `off + len <= 65536`.
- **Stack frames:** Keep fixed constant stack depth at every control-flow join (balanced `sub rsp`/`add rsp`), never write below `rsp` (no red zone), and keep `sp` 16-byte aligned at every call on AArch64.
