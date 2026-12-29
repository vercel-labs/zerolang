# tex/sample_bilinear_rgba8@0.0.0

## x86_64

Sample a WxH RGBA8 texture at Q8 fixed-point coordinates (u_q8, v_q8) with bilinear filtering and selectable wrap mode (0=clamp-to-edge, 1=repeat, 2=mirrored-repeat). Returns packed RGBA8 in u32 (0..0xffffffff) or -1 on invalid bounds.

- ABI: System V AMD64 `zerolang-func-v2` (`rdi` = `tex`, `rsi` = `tex_len`, `rdx` = `wh_packed`, `rcx` = `uv_packed`, `r8` = `wrap_mode` -> `rax` = `rgba8`).
- Bounds: tex_len <= 4096, W/H in [1..64], W*H*4 <= tex_len, wrap_mode in [0..2].
- Code size: 698 bytes.

## arm64

Sample a WxH RGBA8 texture at Q8 fixed-point coordinates (u_q8, v_q8) with bilinear filtering and selectable wrap mode (0=clamp-to-edge, 1=repeat, 2=mirrored-repeat). Returns packed RGBA8 in u32 (0..0xffffffff) or -1 on invalid bounds.

- ABI: AAPCS64 `zerolang-func-arm64-v2` (`x0` = `tex`, `x1` = `tex_len`, `x2` = `wh_packed`, `x3` = `uv_packed`, `x4` = `wrap_mode` -> `x0` = `rgba8`).
- Bounds: tex_len <= 4096, W/H in [1..64], W*H*4 <= tex_len, wrap_mode in [0..2].
- Code size: 584 bytes.
- Parity counterpart of `tex/sample_bilinear_rgba8@0.0.0`.

## wasm32

Sample a WxH RGBA8 texture at Q8 fixed-point coordinates (u_q8, v_q8) with bilinear filtering and selectable wrap mode (0=clamp-to-edge, 1=repeat, 2=mirrored-repeat). Returns packed RGBA8 in u32 (0..0xffffffff) or -1 on invalid bounds.

- Export: `sample_bilinear_rgba8` with signature `(i32 tex, i32 tex_len, i32 wh_packed, i32 uv_packed, i32 wrap_mode) -> i64 rgba8` on `wasm32-browser` (`zerolang-wasm32-browser-v1`).
- Bounds: tex_len <= 4096, W/H in [1..64], W*H*4 <= tex_len, wrap_mode in [0..2].
- Linear memory: 1 page (min=1, max=1, unshared), zero host imports, `side_effect_class: "pure"`.
- Code size: 776 bytes.
- Parity counterpart of `tex/sample_bilinear_rgba8@0.0.0`.
