# tex/mipmap_box2x_rgba8@0.0.1

Tiled and strided RGBA8 2×2 box-filter mipmap downsample supporting full textures up to `4096 × 4096` (64 MiB native / 16 MiB static multi-page `wasm32`, `min_pages: 256, max_pages: 256`) across `x86_64`, `arm64`, and `wasm32`.

- Signature: `(dst, dst_cap, src, src_len, cfg[32]) -> tile_bytes_written | -1`
- `cfg[32]` (8 × little-endian `u32`): `[0] src_w`, `[4] src_h`, `[8] src_stride`, `[12] dst_stride`, `[16] tile_x`, `[20] tile_y`, `[24] tile_w`, `[28] tile_h`.
- Output dimensions: `dst_w = max(1, src_w >> 1)`, `dst_h = max(1, src_h >> 1)`.
- Fails closed (`-1`) on zero dims, `src_w/src_h > 4096`, `src_stride < src_w * 4`, `(src_h - 1) * src_stride + src_w * 4 > src_len`, `tile_w/tile_h == 0`, `tile_x + tile_w > dst_w`, `tile_y + tile_h > dst_h`, `dst_stride < (tile_x + tile_w) * 4`, or `(tile_y + tile_h - 1) * dst_stride + (tile_x + tile_w) * 4 > dst_cap`.
- Odd dimensions clamp `sx1 = min(2*ox + 1, src_w - 1)` and `sy1 = min(2*oy + 1, src_h - 1)` so partial last tiles match full-frame downsampling bit-for-bit.
