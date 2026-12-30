# zstd/fhd_dict_id_bytes@0.0.0

Decodes the RFC 8878 §3.1.1.1.1 `Dictionary_ID` field byte size (`0`, `1`, `2`, or `4`) from the low 2 bits (`fhd & 3`) of a Zstandard `Frame_Header_Descriptor` byte (`0..255`).

- Pure, straight-line, 0 stack bytes, 0 callee-saved registers modified.
- Identical semantics across `x86_64`, `arm64`, and `wasm32`.
