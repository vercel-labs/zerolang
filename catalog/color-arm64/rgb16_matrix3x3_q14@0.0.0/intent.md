# rgb16_matrix3x3_q14@0.0.0

Apply a caller-supplied 3×3 signed Q14 color-space matrix `mat[0..36)` (`9 × i32`, `align: 4`, e.g., sRGB ↔ Display-P3 ↔ Rec.2020 ↔ ACEScg ↔ CIE XYZ) to `npixels` (`0..682`) 16-bit linear RGB pixels `src[0..6*npixels)` (`align: 2`) into `dst[0..6*npixels)` (`align: 2`). Uses 64-bit signed accumulation with `+8192 >> 14` rounding and branchless clamping to `[0, 65535]`. Disjoint buffers. Returns `0`.
