# color/xyz_lab_oklab_convert@0.0.0

Converts a batch of `1..512` `f32×3` color triplets bidirectionally between CIE XYZ (D65), CIE 1976 L\*a\*b\* (D65), and Björn Ottosson OKLab using full-precision 4-step Newton-Raphson cube root (`< 1.1e-7` relative error):
- `mode = 0`: CIE XYZ (D65) → CIE Lab (D65)
- `mode = 1`: CIE Lab (D65) → CIE XYZ (D65)
- `mode = 2`: CIE XYZ (D65) → OKLab
- `mode = 3`: OKLab → CIE XYZ (D65)

## Signature
`(src: ptr<u8>, count: u64, mode: u64, out: ptr<u8>) -> i64`
- `src` (`read`, `align: 4`, `6144` bytes): `count` (`1..512`) finite `f32×3` input triplets (`|v| <= 1e4`).
- `mode`: `0..3` conversion mode.
- `out` (`write`, `align: 4`, `6144` bytes): receives `count` converted `f32×3` triplets.
- Returns `count` on success, or `-1` on invalid parameters or non-finite/out-of-range inputs.
