# mesh3d/obj_line_classify@0.0.0

## x86_64

Classify one Wavefront OBJ or MTL text line into a canonical keyword ID: 0 blank/comment, 1..9 OBJ (v, vt, vn, f, g, o, s, mtllib, usemtl), 10..20 MTL (newmtl, Ka, Kd, Ks, Ke, Ns, Ni, d, illum, map_Kd, map_Bump), or -1 for unknown/overlong token.

- ABI: System V AMD64 `zerolang-func-v2` (`rdi` = `buf`, `rsi` = `len` -> `rax` = `keyword_id`).
- Bounds: Bounded line scan len <= 4096; skips leading spaces/tabs and reads at most 8 keyword bytes.
- Code size: 477 bytes.

## arm64

Classify one Wavefront OBJ or MTL text line into a canonical keyword ID: 0 blank/comment, 1..9 OBJ (v, vt, vn, f, g, o, s, mtllib, usemtl), 10..20 MTL (newmtl, Ka, Kd, Ks, Ke, Ns, Ni, d, illum, map_Kd, map_Bump), or -1 for unknown/overlong token.

- ABI: AAPCS64 `zerolang-func-arm64-v2` (`x0` = `buf`, `x1` = `len` -> `x0` = `keyword_id`).
- Bounds: Bounded line scan len <= 4096; skips leading spaces/tabs and reads at most 8 keyword bytes.
- Code size: 600 bytes.
- Parity counterpart of `mesh3d/obj_line_classify@0.0.0`.

## wasm32

Classify one Wavefront OBJ or MTL text line into a canonical keyword ID: 0 blank/comment, 1..9 OBJ (v, vt, vn, f, g, o, s, mtllib, usemtl), 10..20 MTL (newmtl, Ka, Kd, Ks, Ke, Ns, Ni, d, illum, map_Kd, map_Bump), or -1 for unknown/overlong token.

- Export: `obj_line_classify` with signature `(i32 buf, i32 len) -> i32 keyword_id` on `wasm32-browser` (`zerolang-wasm32-browser-v1`).
- Bounds: Bounded line scan len <= 4096; skips leading spaces/tabs and reads at most 8 keyword bytes.
- Linear memory: 1 page (min=1, max=1, unshared), zero host imports, `side_effect_class: "pure"`.
- Code size: 585 bytes.
- Parity counterpart of `mesh3d/obj_line_classify@0.0.0`.
