# video/perspective_warp_u8@0.0.1

Tiled and strided 3×3 Q16.16 fixed-point homography perspective warp (`dst`, `dst_cap`, `src`, `src_len`, `mat_h[36]`, `cfg[32]`) supporting full 1080p / 2048² / up to `4096 × 4096` frames (16 MiB native & 16 MiB static multi-page `wasm32`, `min_pages: 256, max_pages: 256`) across `x86_64`, `arm64`, and `wasm32`.

- `mat_h[36]`: 9 × little-endian `i32` Q16.16 homography matrix (row-major `m0..m8`).
- `cfg[32]`: 8 × little-endian `u32` `[src_w, src_h, src_stride, dst_stride, tile_x, tile_y, tile_w, tile_h]`.
- For each destination pixel `(ox, oy) = (tile_x + tx, tile_y + ty)`, evaluates `w_den = (m6*ox + m7*oy + m8) >> 16`, `ix = round((m0*ox + m1*oy + m2) / w_den)`, `iy = round((m3*ox + m4*oy + m5) / w_den)`, writing `src[iy * src_stride + ix]` if in-bounds or `0` otherwise.
- Fails closed (`-1`) on zero dims, `src_w/src_h > 4096`, `src_stride < src_w`, `(src_h-1)*src_stride + src_w > src_len`, `tile_w/tile_h == 0`, `tile_x + tile_w > 4096`, `tile_y + tile_h > 4096`, `dst_stride < tile_x + tile_w`, or `(tile_y + tile_h - 1)*dst_stride + (tile_x + tile_w) > dst_cap`. Returns `tile_w * tile_h` on success.
