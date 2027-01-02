# img/resize_lanczos3_2d_rgba8@0.0.0

Separable 2-pass anti-aliased Lanczos-3 image resizer (`L3(u) = sinc(u) * sinc(u/3)` for `|u| < 3`) on packed RGBA8 (`4` bytes/pixel) images with clamp-to-edge borders, range-reduced `f64` kernel evaluation, and signed `i16` Q9.6 intermediate precision (preserving negative Lanczos ringing lobes between horizontal and vertical passes).

## Signature
`(src: ptr<u8>, src_bytes: u64, dst: ptr<u8>, dst_bytes: u64, params: ptr<u8>, scratch: ptr<u8>) -> i64`
- `params` (`read`, 16 bytes, `align: 4`):
  - `[0..3]` `src_w` (`u32`, `[1, 1024]`)
  - `[4..7]` `src_h` (`u32`, `[1, 1024]`, `src_w * src_h <= 65536`)
  - `[8..11]` `dst_w` (`u32`, `[1, 1024]`)
  - `[12..15]` `dst_h` (`u32`, `[1, 1024]`, `dst_w * dst_h <= 65536` and `dst_w * src_h <= 65536`)
- `src` (`read`, `src_bytes >= src_w * src_h * 4`, max `262144`)
- `dst` (`write`, `dst_bytes >= dst_w * dst_h * 4`, max `262144`)
- `scratch` (`readwrite`, `524800` bytes: `[0..511]` 1D Lanczos-3 kernel weights `f32[128]`, `[512..524799]` intermediate `dst_w × src_h` signed `i16[4]` Q9.6 image)
- Returns `0` on success, `-1` on invalid arguments.
