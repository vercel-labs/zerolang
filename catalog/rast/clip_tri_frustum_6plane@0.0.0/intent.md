# rast/clip_tri_frustum_6plane@0.0.0

Homogeneous clip-space 6-plane Sutherland-Hodgman triangle clipper (`[-w, +w]` across Left/Right/Bottom/Top/Near/Far **before** perspective divide) in exact Q16.16 signed fixed-point integer arithmetic (`|val| <= 2^24`). Handles near-plane crossings and `w <= 0` vertices behind the camera with zero division-by-zero or FP drift, linearly interpolating all 8 vertex attributes `(x, y, z, w, u, v, r, g)` via exact 17-bit binary division `t_q16 = floor((|dA| << 16) / (|dA| + |dB|))` and rounded fixed-point lerp.

## Signature
`(tri_in: ptr<u8>, work: ptr<u8>, poly_out: ptr<u8>) -> i64`
- `tri_in` (`read`, `align: 4`, `96` bytes): `3` homogeneous vertices × `8 × i32` (`x, y, z, w, u, v, r, g`) each in `[-16777216..+16777216]`.
- `work` (`readwrite`, `align: 4`, `512` bytes): scratch buffer holding up to `16` intermediate polygon vertices (`32B` each).
- `poly_out` (`readwrite`, `align: 4`, `512` bytes): ping-pong + final clipped convex polygon (`0` or `3..9` vertices × `32B`).
- Returns final clipped vertex count (`0`, or `3..9`) on success, or `-1` if any input attribute exceeds `[-2^24, +2^24]`.
