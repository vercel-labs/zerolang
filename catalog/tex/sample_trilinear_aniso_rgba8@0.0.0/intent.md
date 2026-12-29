# tex/sample_trilinear_aniso_rgba8@0.0.0

## x86_64

Sample a two-level RGBA8 mipmap chain with trilinear LOD blending and up to 8-tap anisotropic filtering along the major footprint axis (desc: 12x i32 = 48B: [w0, h0, off0, w1, h1, off1, u_q8, v_q8, lod_q8, du_q8, dv_q8, aniso_taps]). Returns packed RGBA8 (0..0xffffffff) or -1 on invalid descriptor/bounds.

- ABI: System V AMD64 `zerolang-func-v2` (`rdi` = `tex`, `rsi` = `tex_len`, `rdx` = `desc` -> `rax` = `rgba8`).
- Bounds: tex_len in [4..4096], desc is 48 readable bytes, aniso_taps in [1..8], lod_q8 in [0..256], w0/h0/w1/h1 in [1..64].
- Code size: 1170 bytes.

## arm64

Sample a two-level RGBA8 mipmap chain with trilinear LOD blending and up to 8-tap anisotropic filtering along the major footprint axis (desc: 12x i32 = 48B: [w0, h0, off0, w1, h1, off1, u_q8, v_q8, lod_q8, du_q8, dv_q8, aniso_taps]). Returns packed RGBA8 (0..0xffffffff) or -1 on invalid descriptor/bounds.

- ABI: AAPCS64 `zerolang-func-arm64-v2` (`x0` = `tex`, `x1` = `tex_len`, `x2` = `desc` -> `x0` = `rgba8`).
- Bounds: tex_len in [4..4096], desc is 48 readable bytes, aniso_taps in [1..8], lod_q8 in [0..256], w0/h0/w1/h1 in [1..64].
- Code size: 1052 bytes.
- Parity counterpart of `tex/sample_trilinear_aniso_rgba8@0.0.0`.

## wasm32

Sample a two-level RGBA8 mipmap chain with trilinear LOD blending and up to 8-tap anisotropic filtering along the major footprint axis (desc: 12x i32 = 48B: [w0, h0, off0, w1, h1, off1, u_q8, v_q8, lod_q8, du_q8, dv_q8, aniso_taps]). Returns packed RGBA8 (0..0xffffffff) or -1 on invalid descriptor/bounds.

- Export: `sample_trilinear_aniso_rgba8` with signature `(i32 tex, i32 tex_len, i32 desc) -> i64 rgba8` on `wasm32-browser` (`zerolang-wasm32-browser-v1`).
- Bounds: tex_len in [4..4096], desc is 48 readable bytes, aniso_taps in [1..8], lod_q8 in [0..256], w0/h0/w1/h1 in [1..64].
- Linear memory: 1 page (min=1, max=1, unshared), zero host imports, `side_effect_class: "pure"`.
- Code size: 1325 bytes.
- Parity counterpart of `tex/sample_trilinear_aniso_rgba8@0.0.0`.
