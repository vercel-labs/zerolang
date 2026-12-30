# zstd/block_is_last@0.0.0

Extracts the RFC 8878 §3.1.1.2 `Last_Block` bit (`hdr & 1`, `0 | 1`) from byte 0 of a 3-byte Zstandard block header (`0..255`).

- Pure, straight-line, 0 stack bytes, 0 callee-saved registers modified.
- Identical semantics across `x86_64`, `arm64`, and `wasm32`.
