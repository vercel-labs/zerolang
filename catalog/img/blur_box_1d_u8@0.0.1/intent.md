# img/blur_box_1d_u8@0.0.1

Strided 1D box blur (`dst`, `dst_cap`, `src`, `src_len`, `params[20]`) supporting both horizontal rows (`stride = 1` or `4`) and vertical columns (`stride = row_stride`, e.g. `1920 * 4 = 7680` for 1080p RGBA8) up to `n <= 65,536` elements over buffers up to 16 MiB across `x86_64`, `arm64`, and 16 MiB static multi-page `wasm32` (`min_pages: 256, max_pages: 256`).

- `params[20]` (little-endian): `[0] u32 n`, `[4] i32 radius (clamped 0..16)`, `[8] i32 inv_w_q16`, `[12] u32 dst_stride`, `[16] u32 src_stride`.
- Returns `n` on success (`0` when `n == 0`), or `-1` fail-closed on `n > 65536`, `dst_stride == 0`, `src_stride == 0`, `dst_cap > 16777216`, `src_len > 16777216`, `(n-1)*dst_stride >= dst_cap`, or `(n-1)*src_stride >= src_len`.
