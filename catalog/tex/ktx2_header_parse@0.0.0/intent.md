# tex/ktx2_header_parse@0.0.0

## x86_64

Validate a Khronos KTX2 file header (12-byte identifier, vkFormat, dimensions, faceCount 1|6, levelCount, supercompressionScheme 0..3, and level 0 offset/length bounds against file_len) into out[0..35] (9x u32). Returns level count (>=1) on success or -1 on invalid/out-of-bounds header.

- ABI: System V AMD64 `zerolang-func-v2` (`rdi` = `buf`, `rsi` = `len`, `rdx` = `file_len`, `rcx` = `out` -> `rax` = `level_count`).
- Bounds: Bounded input len in [104, 4096]; out is 36 writable bytes disjoint from buf.
- Code size: 282 bytes.

## arm64

Validate a Khronos KTX2 file header (12-byte identifier, vkFormat, dimensions, faceCount 1|6, levelCount, supercompressionScheme 0..3, and level 0 offset/length bounds against file_len) into out[0..35] (9x u32). Returns level count (>=1) on success or -1 on invalid/out-of-bounds header.

- ABI: AAPCS64 `zerolang-func-arm64-v2` (`x0` = `buf`, `x1` = `len`, `x2` = `file_len`, `x3` = `out` -> `x0` = `level_count`).
- Bounds: Bounded input len in [104, 4096]; out is 36 writable bytes disjoint from buf.
- Code size: 304 bytes.
- Parity counterpart of `tex/ktx2_header_parse@0.0.0`.

## wasm32

Validate a Khronos KTX2 file header (12-byte identifier, vkFormat, dimensions, faceCount 1|6, levelCount, supercompressionScheme 0..3, and level 0 offset/length bounds against file_len) into out[0..35] (9x u32). Returns level count (>=1) on success or -1 on invalid/out-of-bounds header.

- Export: `ktx2_header_parse` with signature `(i32 buf, i32 len, i32 file_len, i32 out) -> i32 level_count` on `wasm32-browser` (`zerolang-wasm32-browser-v1`).
- Bounds: Bounded input len in [104, 4096]; out is 36 writable bytes disjoint from buf.
- Linear memory: 1 page (min=1, max=1, unshared), zero host imports, `side_effect_class: "mem_write"`.
- Code size: 487 bytes.
- Parity counterpart of `tex/ktx2_header_parse@0.0.0`.
