# tex/bc12345_block_decode@0.0.0

## x86_64

Decode one 4x4 BC1 (fmt=1, 8B), BC2 (fmt=2, 16B), BC3 (fmt=3, 16B), BC4 (fmt=4, 8B), or BC5 (fmt=5, 16B) texture compression block into 64 RGBA8 bytes. Returns 64 on success or -1 on invalid format or truncated input.

- ABI: System V AMD64 `zerolang-func-v2` (`rdi` = `fmt`, `rsi` = `src`, `rdx` = `src_len`, `rcx` = `dst` -> `rax` = `bytes_written`).
- Bounds: src_len <= 4096 (>=8 for BC1/BC4, >=16 for BC2/BC3/BC5); dst is 64 writable bytes disjoint from src.
- Code size: 940 bytes.

## arm64

Decode one 4x4 BC1 (fmt=1, 8B), BC2 (fmt=2, 16B), BC3 (fmt=3, 16B), BC4 (fmt=4, 8B), or BC5 (fmt=5, 16B) texture compression block into 64 RGBA8 bytes. Returns 64 on success or -1 on invalid format or truncated input.

- ABI: AAPCS64 `zerolang-func-arm64-v2` (`x0` = `fmt`, `x1` = `src`, `x2` = `src_len`, `x3` = `dst` -> `x0` = `bytes_written`).
- Bounds: src_len <= 4096 (>=8 for BC1/BC4, >=16 for BC2/BC3/BC5); dst is 64 writable bytes disjoint from src.
- Code size: 856 bytes.
- Parity counterpart of `tex/bc12345_block_decode@0.0.0`.

## wasm32

Decode one 4x4 BC1 (fmt=1, 8B), BC2 (fmt=2, 16B), BC3 (fmt=3, 16B), BC4 (fmt=4, 8B), or BC5 (fmt=5, 16B) texture compression block into 64 RGBA8 bytes. Returns 64 on success or -1 on invalid format or truncated input.

- Export: `bc12345_block_decode` with signature `(i32 fmt, i32 src, i32 src_len, i32 dst) -> i32 bytes_written` on `wasm32-browser` (`zerolang-wasm32-browser-v1`).
- Bounds: src_len <= 4096 (>=8 for BC1/BC4, >=16 for BC2/BC3/BC5); dst is 64 writable bytes disjoint from src.
- Linear memory: 1 page (min=1, max=1, unshared), zero host imports, `side_effect_class: "mem_write"`.
- Code size: 1107 bytes.
- Parity counterpart of `tex/bc12345_block_decode@0.0.0`.
