# quic/varint_decode_u64@0.0.0

## x86_64

Decode an RFC 9000 §16 big-endian QUIC variable-length integer (`1`, `2`, `4`, or `8` bytes determined by the top two bits of `buf[0]`) from `[buf, buf + len)`. Returns the unsigned 62-bit integer value (`0..4611686018427387903`), or `0` if `len == 0` or `len < encoded_len` (pair with `quic/varint_len` to validate available byte length).

- ABI: `rdi = buf` (readable, span `rsi`), `rsi = len` -> `rax = value` (`0..profile.max_u64`).

## arm64

Decode an RFC 9000 §16 QUIC variable-length integer -> `0..4611686018427387903`, or `0` if truncated.

- ABI: `x0 = buf` (readable, span `x1`), `x1 = len` -> `x0 = value` (`0..profile.max_u64`).

## wasm32

Decode an RFC 9000 §16 QUIC variable-length integer (`i64`) -> `0..4611686018427387903`, or `0` if truncated.
