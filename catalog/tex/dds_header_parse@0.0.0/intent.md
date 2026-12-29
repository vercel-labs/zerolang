# tex/dds_header_parse@0.0.0

## x86_64

Validate a DirectDraw Surface (DDS) legacy or DX10 extended header, mapping FourCC (DXT1/3/5, ATI1/2, BC4/5) and DXGI BC1-BC7 formats into out[0..23] ([width, height, mips, format_code, data_off, block_bytes]). Returns data offset (128 or 148) or -1 on invalid/unsupported format.

- ABI: System V AMD64 `zerolang-func-v2` (`rdi` = `buf`, `rsi` = `len`, `rdx` = `out` -> `rax` = `data_offset`).
- Bounds: Bounded input len in [128, 4096] (148 for DX10); out is 24 writable bytes disjoint from buf.
- Code size: 543 bytes.

## arm64

Validate a DirectDraw Surface (DDS) legacy or DX10 extended header, mapping FourCC (DXT1/3/5, ATI1/2, BC4/5) and DXGI BC1-BC7 formats into out[0..23] ([width, height, mips, format_code, data_off, block_bytes]). Returns data offset (128 or 148) or -1 on invalid/unsupported format.

- ABI: AAPCS64 `zerolang-func-arm64-v2` (`x0` = `buf`, `x1` = `len`, `x2` = `out` -> `x0` = `data_offset`).
- Bounds: Bounded input len in [128, 4096] (148 for DX10); out is 24 writable bytes disjoint from buf.
- Code size: 552 bytes.
- Parity counterpart of `tex/dds_header_parse@0.0.0`.

## wasm32

Validate a DirectDraw Surface (DDS) legacy or DX10 extended header, mapping FourCC (DXT1/3/5, ATI1/2, BC4/5) and DXGI BC1-BC7 formats into out[0..23] ([width, height, mips, format_code, data_off, block_bytes]). Returns data offset (128 or 148) or -1 on invalid/unsupported format.

- Export: `dds_header_parse` with signature `(i32 buf, i32 len, i32 out) -> i32 data_offset` on `wasm32-browser` (`zerolang-wasm32-browser-v1`).
- Bounds: Bounded input len in [128, 4096] (148 for DX10); out is 24 writable bytes disjoint from buf.
- Linear memory: 1 page (min=1, max=1, unshared), zero host imports, `side_effect_class: "mem_write"`.
- Code size: 719 bytes.
- Parity counterpart of `tex/dds_header_parse@0.0.0`.
