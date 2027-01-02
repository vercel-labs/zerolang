# img/blur_gaussian_rgba8@0.0.0

Separable 2-pass Gaussian blur on packed RGBA8 (`4` bytes/pixel) images with clamp-to-edge borders, range-reduced `f64` Gaussian kernel generation (`exp(-d^2 / (2*sigma^2))`), and 8.8 fixed-point (`u16`) horizontal intermediate precision.

## Signature
`(src: ptr<u8>, src_bytes: u64, dst: ptr<u8>, dst_bytes: u64, params: ptr<u8>, scratch: ptr<u8>) -> i64`
- `params` (`read`, 16 bytes, `align: 4`):
  - `[0..3]` `width` (`u32`, `[1, 1024]`)
  - `[4..7]` `height` (`u32`, `[1, 1024]`, `width * height <= 65536`)
  - `[8..11]` `sigma` (`f32`, strictly in `(0.0, 16.0]`, NaN-rejected)
  - `[12..15]` `radius` (`u32`, `[1, 32]`; kernel width = `2 * radius + 1 <= 65`)
- `src` (`read`, `src_bytes >= width * height * 4`, max `262144`)
- `dst` (`write`, `dst_bytes >= width * height * 4`, max `262144`)
- `scratch` (`readwrite`, `524800` bytes: `[0..511]` kernel weights, `[512..524799]` intermediate `u16[4]` image)
- Returns `0` on success, `-1` on invalid arguments.
