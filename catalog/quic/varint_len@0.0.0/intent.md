# quic/varint_len@0.0.0

## x86_64

Return the RFC 9000 §16 encoded byte length (`1`, `2`, `4`, or `8`) of a QUIC variable-length integer given its first byte `b0` (`0..255`), determined by the two most significant bits `b0 >> 6`: `00`->`1`, `01`->`2`, `10`->`4`, `11`->`8`.

- ABI: `rdi = b0` (`0..255`) -> `rax = len` (`1..8`).

## arm64

Return the RFC 9000 §16 QUIC varint byte length (`1 | 2 | 4 | 8`) for first byte `b0` (`0..255`).

- ABI: `x0 = b0` (`0..255`) -> `x0 = len` (`1..8`).

## wasm32

Return the RFC 9000 §16 QUIC varint byte length (`1 | 2 | 4 | 8`) for first byte `b0`.
