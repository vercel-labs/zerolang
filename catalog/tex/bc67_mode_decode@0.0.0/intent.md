# tex/bc67_mode_decode@0.0.0

## x86_64

Decode one 16-byte BC7 Mode 6 (fmt=7, 7-bit RGBA endpoints + unique P-bits + 4-bit indices) or BC6H UF16 Mode 3 (fmt=6, 10-bit RGB endpoints with D3D11/Khronos 10-bit unquantization, FinishUnquantize to IEEE-754 binary16, and clamped FP16-to-UNORM8 conversion) 4x4 block into 64 RGBA8 bytes. Fails closed with -2 on unsupported modes or -1 on reserved/invalid blocks.

- ABI: System V AMD64 `zerolang-func-v2` (`rdi` = `fmt`, `rsi` = `src`, `rdx` = `src_len`, `rcx` = `dst` -> `rax` = `bytes_written`).
- Bounds: src_len in [16, 4096]; dst is 64 writable bytes disjoint from src.
- Code size: 899 bytes.

## arm64

Decode one 16-byte BC7 Mode 6 (fmt=7, 7-bit RGBA endpoints + unique P-bits + 4-bit indices) or BC6H UF16 Mode 3 (fmt=6, 10-bit RGB endpoints with D3D11/Khronos 10-bit unquantization, FinishUnquantize to IEEE-754 binary16, and clamped FP16-to-UNORM8 conversion) 4x4 block into 64 RGBA8 bytes. Fails closed with -2 on unsupported modes or -1 on reserved/invalid blocks.

- ABI: AAPCS64 `zerolang-func-arm64-v2` (`x0` = `fmt`, `x1` = `src`, `x2` = `src_len`, `x3` = `dst` -> `x0` = `bytes_written`).
- Bounds: src_len in [16, 4096]; dst is 64 writable bytes disjoint from src.
- Code size: 744 bytes.
- Parity counterpart of `tex/bc67_mode_decode@0.0.0`.

## wasm32

Decode one 16-byte BC7 Mode 6 (fmt=7, 7-bit RGBA endpoints + unique P-bits + 4-bit indices) or BC6H UF16 Mode 3 (fmt=6, 10-bit RGB endpoints with D3D11/Khronos 10-bit unquantization, FinishUnquantize to IEEE-754 binary16, and clamped FP16-to-UNORM8 conversion) 4x4 block into 64 RGBA8 bytes. Fails closed with -2 on unsupported modes or -1 on reserved/invalid blocks.

- Export: `bc67_mode_decode` with signature `(i32 fmt, i32 src, i32 src_len, i32 dst) -> i32 bytes_written` on `wasm32-browser` (`zerolang-wasm32-browser-v1`).
- Bounds: src_len in [16, 4096]; dst is 64 writable bytes disjoint from src.
- Linear memory: 1 page (min=1, max=1, unshared), zero host imports, `side_effect_class: "mem_write"`.
- Code size: 951 bytes.
- Parity counterpart of `tex/bc67_mode_decode@0.0.0`.
