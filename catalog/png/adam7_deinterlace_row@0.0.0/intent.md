# png/adam7_deinterlace_row@0.0.0

Scatters one decoded RGBA8 scanline of an RFC 2083 Adam7 interlace pass (`pass ∈ 0..6`) into a strided full-frame RGBA8 destination buffer (`width, height <= 4096`, up to 64 MiB native / 16 MiB static multi-page `wasm32`).

- Signature: `(dst_rgba, dst_cap, pass_row, row_bytes, cfg[28]) -> pixels_written | -1`
- `cfg[28]` (7 × little-endian `u32`): `[0] width`, `[4] height`, `[8] dst_stride`, `[12] pass (0..6)`, `[16] pass_y`, `[20] pass_w`, `[24] flags (0)`.
- Adam7 `(x0, y0, dx, dy)` schedule: pass 0 `(0,0,8,8)`, pass 1 `(4,0,8,8)`, pass 2 `(0,4,4,8)`, pass 3 `(2,0,4,4)`, pass 4 `(0,2,2,4)`, pass 5 `(1,0,2,2)`, pass 6 `(0,1,1,2)`.
- Fails closed (`-1`) on `pass > 6`, zero/over-cap dims, `dst_stride < width*4`, `(height-1)*dst_stride + width*4 > dst_cap`, mismatched `pass_w`, `pass_y >= expected_pass_h`, or `pass_w*4 > row_bytes`.
