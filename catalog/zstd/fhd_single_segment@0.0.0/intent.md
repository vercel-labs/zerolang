# zstd/fhd_single_segment@0.0.0

Extracts the RFC 8878 §3.1.1.1.1 `Single_Segment_Flag` bit (`(fhd >> 5) & 1`, `0 | 1`) from a Zstandard `Frame_Header_Descriptor` byte (`0..255`).

- Pure, straight-line, 0 stack bytes, 0 callee-saved registers modified.
- Identical semantics across `x86_64`, `arm64`, and `wasm32`.
