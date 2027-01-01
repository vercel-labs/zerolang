# jpeg/mcu_chroma_resample@0.0.0

Converts one decoded JPEG YCbCr MCU (`4:4:4` 8×8, `4:2:2` 16×8, or `4:2:0` 16×16) into a strided RGBA8 image buffer up to 4096×4096 with exact JFIF BT.601 full-range fixed-point math and partial edge-MCU clipping across `x86_64`, `arm64`, and `wasm32`.

- Signature: `(dst_rgba, dst_cap, y_blocks[256], cb_block[64], cr_block[64], cfg[32]) -> pixels_written | -1`
- `cfg[32]` (`8 × u32` LE): `img_w`, `img_h`, `dst_stride`, `mcu_x`, `mcu_y`, `h_samp` (`1` or `2`), `v_samp` (`1` or `2`), `flags` (`0`).
- Exact JFIF BT.601 fixed-point conversion (`Q16`, `+32768 >> 16`): `R = clamp(Y + ((91881*cr + 32768) >> 16), 0, 255)`, `G = clamp(Y - ((22554*cb + 46802*cr + 32768) >> 16), 0, 255)`, `B = clamp(Y + ((116130*cb + 32768) >> 16), 0, 255)`, `A = 255`.
