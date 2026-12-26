# Calling Convention: wasm/im2col_tile_f32@0.0.0 (wasm32-browser)

- Export: `im2col_3x3_f32(src: i32, dst: i32, h: i32, w: i32, out_y0: i32, out_h: i32, stride: i32, pad: i32) -> i32`
- Memory: exported unshared `memory` (`min = 1`, `max = 1`, 65536 bytes, flags `0x01`)
- Inputs: `src` (`h*w*4` B), `dst` (`out_h*out_w*9*4` B, disjoint from `src`), `1 <= h,w <= 128`, `stride ∈ {1, 2}`, `pad ∈ {0, 1}`
- Output: `0` on success, `1` untouched on invalid geometry/span/overlap
