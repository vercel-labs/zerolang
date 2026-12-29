# mesh3d/stl_classify_and_count@0.0.0

## x86_64

Classify an STL stream prefix as binary (exact 84 + 50*tri_count file_len match, returns tri_count >= 0) or ASCII (starts with "solid" + whitespace/printable 80-byte prefix, returns -2), or -1 on malformed input.

- ABI: System V AMD64 `zerolang-func-v2` (`rdi` = `buf`, `rsi` = `buf_len`, `rdx` = `file_len` -> `rax` = `kind_or_count`).
- Bounds: Bounded input buf_len <= 4096; scans at most 80 prefix bytes.
- Code size: 146 bytes.

## arm64

Classify an STL stream prefix as binary (exact 84 + 50*tri_count file_len match, returns tri_count >= 0) or ASCII (starts with "solid" + whitespace/printable 80-byte prefix, returns -2), or -1 on malformed input.

- ABI: AAPCS64 `zerolang-func-arm64-v2` (`x0` = `buf`, `x1` = `buf_len`, `x2` = `file_len` -> `x0` = `kind_or_count`).
- Bounds: Bounded input buf_len <= 4096; scans at most 80 prefix bytes.
- Code size: 200 bytes.
- Parity counterpart of `mesh3d/stl_classify_and_count@0.0.0`.

## wasm32

Classify an STL stream prefix as binary (exact 84 + 50*tri_count file_len match, returns tri_count >= 0) or ASCII (starts with "solid" + whitespace/printable 80-byte prefix, returns -2), or -1 on malformed input.

- Export: `stl_classify_and_count` with signature `(i32 buf, i32 buf_len, i32 file_len) -> i32 kind_or_count` on `wasm32-browser` (`zerolang-wasm32-browser-v1`).
- Bounds: Bounded input buf_len <= 4096; scans at most 80 prefix bytes.
- Linear memory: 1 page (min=1, max=1, unshared), zero host imports, `side_effect_class: "pure"`.
- Code size: 310 bytes.
- Parity counterpart of `mesh3d/stl_classify_and_count@0.0.0`.
