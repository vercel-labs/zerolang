# icmp/echo_seq_be@0.0.0

## x86_64

Return the big-endian `u16` Echo Sequence Number (`0..65535`) at `buf[6..8]` when `len >= 8`, `buf[1] == 0`, and `buf[0]` is ICMPv4/ICMPv6 Echo Request/Reply (`0`, `8`, `128`, or `129`), else `-1`.

- ABI: `rdi = buf` (readable, span `rsi`), `rsi = len` -> `rax = seq` (`-1 | 0..65535`).
- Edge cases: `<8` bytes -> `-1`; ICMPv4 Echo Req (`seq=0x0102`) -> `258`; ICMPv6 Echo Reply (`seq=0xffff`) -> `65535`; non-echo type or non-zero code -> `-1`.

## arm64

Return the big-endian `u16` Echo Sequence Number (`0..65535`) at `buf[6..8]` when `len >= 8`, `buf[1] == 0`, and `buf[0]` is ICMPv4/ICMPv6 Echo Request/Reply (`0`, `8`, `128`, or `129`), else `-1`.

- ABI: `x0 = buf` (readable, span `x1`), `x1 = len` -> `x0 = seq` (`-1 | 0..65535`).
- Edge cases: `<8` bytes -> `-1`; ICMPv4 Echo Req (`seq=0x0102`) -> `258`; ICMPv6 Echo Reply (`seq=0xffff`) -> `65535`; non-echo type or non-zero code -> `-1`.

## wasm32

Return BE u16 Echo sequence at `buf[6..8]` when `len >= 8`, `buf[1] == 0`, `buf[0] in {0, 8, 128, 129}`, else `-1`.

- ABI: `(buf: i32, len: i32) -> seq: i32`.
