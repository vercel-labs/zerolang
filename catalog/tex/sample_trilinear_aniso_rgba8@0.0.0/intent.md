# tex/sample_trilinear_aniso_rgba8@0.0.0

## x86_64

Sample a two-level RGBA8 mipmap chain with trilinear LOD blending and up to 8-tap anisotropic filtering along the major footprint axis (desc: 13x u32 = 52B). Returns packed RGBA8 (0..0xffffffff) or -1 on invalid descriptor/bounds.

- ABI: System V AMD64 `zerolang-func-v2` (`rdi` = `tex`, `rsi` = `tex_len`, `rdx` = `desc` -> `rax` = `rgba8`).
- Bounds: tex_len <= 4096, desc is 52 readable bytes, aniso_taps in [1..8], lod_frac in [0..256], wrap_mode in [0..2].
- Code size: 1170 bytes.

## arm64

Sample a two-level RGBA8 mipmap chain with trilinear LOD blending and up to 8-tap anisotropic filtering along the major footprint axis (desc: 13x u32 = 52B). Returns packed RGBA8 (0..0xffffffff) or -1 on invalid descriptor/bounds.

- ABI: AAPCS64 `zerolang-func-arm64-v2` (`x0` = `tex`, `x1` = `tex_len`, `x2` = `desc` -> `x0` = `rgba8`).
- Bounds: tex_len <= 4096, desc is 52 readable bytes, aniso_taps in [1..8], lod_frac in [0..256], wrap_mode in [0..2].
- Code size: 1052 bytes.
- Parity counterpart of `tex/sample_trilinear_aniso_rgba8@0.0.0`.

## wasm32

Sample a two-level RGBA8 mipmap chain with trilinear LOD blending and up to 8-tap anisotropic filtering along the major footprint axis (desc: 13x u32 = 52B). Returns packed RGBA8 (0..0xffffffff) or -1 on invalid descriptor/bounds.

- Export: `sample_trilinear_aniso_rgba8` with signature `(i32 tex, i32 tex_len, i32 desc) -> i64 rgba8` on `wasm32-browser` (`zerolang-wasm32-browser-v1`).
- Bounds: tex_len <= 4096, desc is 52 readable bytes, aniso_taps in [1..8], lod_frac in [0..256], wrap_mode in [0..2].
- Linear memory: 1 page (min=1, max=1, unshared), zero host imports, `side_effect_class: "pure"`.
- Code size: 1325 bytes.
- Parity counterpart of `tex/sample_trilinear_aniso_rgba8@0.0.0`.
