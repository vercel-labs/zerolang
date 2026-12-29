# tex/bake_uv_tri_raster@0.0.0

## x86_64

Rasterize one 2D UV-space triangle (Q4 sub-pixel vertices + 3 RGBA8 vertex attributes in 48-byte desc) into a WxH RGBA8 bake target using exact integer edge-function barycentric interpolation (handles both CCW and CW winding). Returns baked texel count or -1 on invalid bounds.

- ABI: System V AMD64 `zerolang-func-v2` (`rdi` = `dst`, `rsi` = `dst_cap`, `rdx` = `wh_packed`, `rcx` = `desc` -> `rax` = `baked_texels`).
- Bounds: dst_cap <= 4096, W/H in [1..32], W*H*4 <= dst_cap, desc is 48 readable bytes with vertex coords in [-4096..4096].
- Code size: 803 bytes.

## arm64

Rasterize one 2D UV-space triangle (Q4 sub-pixel vertices + 3 RGBA8 vertex attributes in 48-byte desc) into a WxH RGBA8 bake target using exact integer edge-function barycentric interpolation (handles both CCW and CW winding). Returns baked texel count or -1 on invalid bounds.

- ABI: AAPCS64 `zerolang-func-arm64-v2` (`x0` = `dst`, `x1` = `dst_cap`, `x2` = `wh_packed`, `x3` = `desc` -> `x0` = `baked_texels`).
- Bounds: dst_cap <= 4096, W/H in [1..32], W*H*4 <= dst_cap, desc is 48 readable bytes with vertex coords in [-4096..4096].
- Code size: 596 bytes.
- Parity counterpart of `tex/bake_uv_tri_raster@0.0.0`.

## wasm32

Rasterize one 2D UV-space triangle (Q4 sub-pixel vertices + 3 RGBA8 vertex attributes in 48-byte desc) into a WxH RGBA8 bake target using exact integer edge-function barycentric interpolation (handles both CCW and CW winding). Returns baked texel count or -1 on invalid bounds.

- Export: `bake_uv_tri_raster` with signature `(i32 dst, i32 dst_cap, i32 wh_packed, i32 desc) -> i32 baked_texels` on `wasm32-browser` (`zerolang-wasm32-browser-v1`).
- Bounds: dst_cap <= 4096, W/H in [1..32], W*H*4 <= dst_cap, desc is 48 readable bytes with vertex coords in [-4096..4096].
- Linear memory: 1 page (min=1, max=1, unshared), zero host imports, `side_effect_class: "mem_write"`.
- Code size: 745 bytes.
- Parity counterpart of `tex/bake_uv_tri_raster@0.0.0`.
