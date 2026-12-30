# quic/is_initial_v1@0.0.0

## x86_64

Return `1` if `[buf, buf + len)` starts with a valid RFC 9000 QUIC v1 Initial packet header: `len >= 7`, `(buf[0] & 0xf0) == 0xc0` (Long Header + Fixed Bit + Initial type `0`), version `buf[1..5] == 00 00 00 01`, `dcid_len <= 20`, `scid_len <= 20`, and `len >= 7 + dcid_len + scid_len`, else `0`.

- ABI: `rdi = buf` (readable, span `rsi`), `rsi = len` -> `rax = is_initial` (`0 | 1`).

## arm64

Return `1` iff `[buf, buf + len)` starts with a valid RFC 9000 QUIC v1 Initial packet header, else `0`.

- ABI: `x0 = buf` (readable, span `x1`), `x1 = len` -> `x0 = is_initial` (`0 | 1`).

## wasm32

Return `1` iff `[buf, buf + len)` starts with a valid RFC 9000 QUIC v1 Initial packet header, else `0`.
