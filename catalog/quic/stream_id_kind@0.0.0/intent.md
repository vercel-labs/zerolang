# quic/stream_id_kind@0.0.0

## x86_64

Classify a QUIC stream ID (`u32` or low 32 bits) per RFC 9000 §2.1 (`sid & 3`):
- `0`: Client-initiated Bidirectional
- `1`: Server-initiated Bidirectional
- `2`: Client-initiated Unidirectional
- `3`: Server-initiated Unidirectional

- ABI: `rdi = sid` (`0..4294967295`) -> `rax = kind` (`0..3`).

## arm64

Classify a QUIC stream ID per RFC 9000 §2.1 (`sid & 3`).

- ABI: `x0 = sid` (`0..4294967295`) -> `x0 = kind` (`0..3`).

## wasm32

Classify a QUIC stream ID per RFC 9000 §2.1 (`sid & 3`).
