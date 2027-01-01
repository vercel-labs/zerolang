# rast/msaa4x_resolve_rgba8@0.0.0

Resolves `n_pixels` (`1..256`, e.g. a `16×16` G-buffer/color tile) of 4× MSAA sub-samples (`4 × RGBA8` = `16` bytes per pixel) into packed `RGBA8` pixels using exact rounded box-filter averaging `((s0 + s1 + s2 + s3 + 2) >> 2)` per channel.

## Signature
`(samples: ptr<u8>, n_pixels: u64, out_rgba: ptr<u8>) -> i64`
- `samples` (`read`, `align: 4`, `4096` bytes): `n_pixels × 16` bytes (`4` sub-samples × `4` channels `R,G,B,A`).
- `n_pixels`: `1..256`.
- `out_rgba` (`write`, `align: 4`, `1024` bytes): `n_pixels × 4` resolved `RGBA8` bytes.
- Returns `n_pixels` on success, or `-1` if `n_pixels == 0 || n_pixels > 256`.
