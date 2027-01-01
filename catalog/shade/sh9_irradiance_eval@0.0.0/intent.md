# shade/sh9_irradiance_eval@0.0.0

Exact 9-coefficient, 3-band (`L0, L1, L2`) Spherical Harmonics diffuse irradiance evaluator in deterministic Q15 signed fixed-point arithmetic (zero FP drift, bit-exact across x86-64, AArch64, and Wasm32). Evaluates the Ramamoorthi-Hanrahan basis `[1, y, z, x, xy, yz, (3z²-1)/2, zx, (x²-y²)/2]` against 9 pre-convolved RGB SH coefficients and outputs clamped non-negative Q12 HDR irradiance `(R, G, B)`.

## Signature
`(normal_q15: ptr<u8>, coeffs_rgb: ptr<u8>, out_rgb: ptr<u8>) -> i64`
- `normal_q15` (`read`, `align: 4`, `12` bytes): `(i32 nx, i32 ny, i32 nz)` each in `[-32768..+32768]`.
- `coeffs_rgb` (`read`, `align: 4`, `108` bytes): `9 × 3` signed `i32` SH9 RGB coefficients in `[-1048576..+1048576]`.
- `out_rgb` (`write`, `align: 4`, `12` bytes): `3 × u32` clamped `[0..65535]` Q12 diffuse irradiance `(R, G, B)`.
- Returns `0` on success, or `-1` if any normal component exceeds `[-32768..+32768]` or any coefficient exceeds `[-1048576..+1048576]`.
