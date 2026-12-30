# icmp/write_echo_hdr@0.0.0

## x86_64

Write an 8-byte ICMPv4/ICMPv6 Echo Request/Reply header (zeroed checksum, big-endian `id_seq = (id << 16) | seq`) into `dst[0..cap)` when `cap >= 8` and `type in {0, 8, 128, 129}` and return `8`, else leave memory unchanged and return `0`.

- ABI: `rdi = dst`, `rsi = cap`, `rdx = type` (`0..255`), `rcx = id_seq` (`u32`) -> `rax = written` (`0 | 8`).

## arm64

- ABI: `x0 = dst`, `x1 = cap`, `x2 = type`, `x3 = id_seq` -> `x0 = written`.

## wasm32

- ABI: `(dst: i32, cap: i32, type: i32, id_seq: i32) -> written: i32` (`wasm32-browser`, `mem_write`).
