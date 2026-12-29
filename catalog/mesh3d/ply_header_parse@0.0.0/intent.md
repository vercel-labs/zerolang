# mesh3d/ply_header_parse@0.0.0

## x86_64

Parse a Stanford PLY mesh header (magic "ply", format ascii|binary_little_endian|binary_big_endian, vertex/face element counts, and end_header terminator) into out[0..15] ([format, vertex_count, face_count, header_len]). Returns header byte length or -1 on malformed/unterminated header.

- ABI: System V AMD64 `zerolang-func-v2` (`rdi` = `buf`, `rsi` = `len`, `rdx` = `out` -> `rax` = `header_bytes`).
- Bounds: Single-pass bounded scan over len in [16, 4096]; out is 16 writable bytes disjoint from buf.
- Code size: 775 bytes.

## arm64

Parse a Stanford PLY mesh header (magic "ply", format ascii|binary_little_endian|binary_big_endian, vertex/face element counts, and end_header terminator) into out[0..15] ([format, vertex_count, face_count, header_len]). Returns header byte length or -1 on malformed/unterminated header.

- ABI: AAPCS64 `zerolang-func-arm64-v2` (`x0` = `buf`, `x1` = `len`, `x2` = `out` -> `x0` = `header_bytes`).
- Bounds: Single-pass bounded scan over len in [16, 4096]; out is 16 writable bytes disjoint from buf.
- Code size: 792 bytes.
- Parity counterpart of `mesh3d/ply_header_parse@0.0.0`.

## wasm32

Parse a Stanford PLY mesh header (magic "ply", format ascii|binary_little_endian|binary_big_endian, vertex/face element counts, and end_header terminator) into out[0..15] ([format, vertex_count, face_count, header_len]). Returns header byte length or -1 on malformed/unterminated header.

- Export: `ply_header_parse` with signature `(i32 buf, i32 len, i32 out) -> i32 header_bytes` on `wasm32-browser` (`zerolang-wasm32-browser-v1`).
- Bounds: Single-pass bounded scan over len in [16, 4096]; out is 16 writable bytes disjoint from buf.
- Linear memory: 1 page (min=1, max=1, unshared), zero host imports, `side_effect_class: "mem_write"`.
- Code size: 831 bytes.
- Parity counterpart of `mesh3d/ply_header_parse@0.0.0`.
