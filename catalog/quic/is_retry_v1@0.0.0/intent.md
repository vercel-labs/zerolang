# quic/is_retry_v1@0.0.0

## x86_64

Return `1` if `[buf, buf + len)` is a structurally valid RFC 9000 QUIC v1 Retry packet: `len >= 23`, `(buf[0] & 0xf0) == 0xf0` (Long Header + Fixed Bit + Retry type `3`), version `buf[1..5] == 00 00 00 01`, `dcid_len <= 20`, `scid_len <= 20`, and `len >= 23 + dcid_len + scid_len` (allowing for the mandatory 16-byte Retry Integrity Tag), else `0`.

- ABI: `rdi = buf` (readable, span `rsi`), `rsi = len` -> `rax = is_retry` (`0 | 1`).

## arm64

Return `1` iff `[buf, buf + len)` is a structurally valid RFC 9000 QUIC v1 Retry packet, else `0`.

- ABI: `x0 = buf` (readable, span `x1`), `x1 = len` -> `x0 = is_retry` (`0 | 1`).

## wasm32

Return `1` iff `[buf, buf + len)` is a structurally valid RFC 9000 QUIC v1 Retry packet, else `0`.
