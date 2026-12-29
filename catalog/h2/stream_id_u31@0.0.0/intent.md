# h2/stream_id_u31@0.0.0

## x86_64

Decode the big-endian 31-bit RFC 9113 §4.1 HTTP/2 stream identifier from `buf[5..9]` (masking off the reserved R-bit `& 0x7fffffff`) of a 9-byte frame header at `[buf, buf + len)`, or return `-1` if `len < 9`.

- ABI: `rdi = buf` (readable, span `rsi`), `rsi = len` -> `rax = sid` (`-1` or `0..2147483647`).
- Edge cases: `<9` bytes -> `-1`; stream `0` -> `0`; stream `1` with R-bit set (`80 00 00 01`) -> `1`; max `ff ff ff ff` -> `2147483647`.

## arm64

Decode the big-endian 31-bit RFC 9113 §4.1 HTTP/2 stream identifier from `buf[5..9]` (masking off the reserved R-bit `& 0x7fffffff`) of a 9-byte frame header at `[buf, buf + len)`, or return `-1` if `len < 9`.

- ABI: `x0 = buf` (readable, span `x1`), `x1 = len` -> `x0 = sid` (`-1` or `0..2147483647`).
- Edge cases: `<9` bytes -> `-1`; stream `0` -> `0`; stream `1` with R-bit set (`80 00 00 01`) -> `1`; max `ff ff ff ff` -> `2147483647`.
