# color/bradford_cat_matrix@0.0.0

Computes the exact 3×3 ICC.1 Annex E.3 Bradford Chromatic Adaptation Transform (CAT) matrix `M_CAT = M_B^-1 · diag(M_B·Wd / M_B·Ws) · M_B` from source CIE XYZ whitepoint `Ws` to destination CIE XYZ whitepoint `Wd` (e.g. D65 ↔ D50 PCS), outputting a row-major 3×3 `f32` matrix directly consumable by `color/cs_matrix_f32`.

## Signature
`(whitepoints: ptr<u8>, out_mat: ptr<u8>) -> i64`
- `whitepoints` (`read`, `align: 4`, `24` bytes): `{ src_x, src_y, src_z, dst_x, dst_y, dst_z: f32 }`, each finite in `[0.01, 10.0]`.
- `out_mat` (`write`, `align: 4`, `36` bytes): row-major `3×3` `f32` adaptation matrix `M_CAT`.
- Returns `0` on success, or `-1` on non-finite/out-of-range whitepoints or degenerate cone response (`|Cs[k]| < 1e-4`).
