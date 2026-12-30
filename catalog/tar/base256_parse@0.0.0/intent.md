# tar/base256_parse@0.0.0

Parse a 12-byte GNU/POSIX tar base-256 non-negative big-endian integer field `[buf, buf + len)` (`len == 12`, `buf[0] == 0x80`, `buf[1..4] == 0`, `(buf[4] & 0x80) == 0`) into an unsigned 63-bit integer (`0..9223372036854775807`), or return `-1` if short, wrong length, not base-256, negative, or overflowing 63 bits.

- ABI (x86_64): `rdi = buf` (readable, span `rsi`), `rsi = len` -> `rax = val` (`-1` or `0..9223372036854775807`).
- ABI (arm64): `x0 = buf` (readable, span `x1`), `x1 = len` -> `x0 = val` (`-1` or `0..9223372036854775807`).
- ABI (wasm32): `(buf: i32, len: i32) -> i64` (`-1` or `0..9223372036854775807`).
