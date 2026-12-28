# Calling Convention: gfx2d-wasm/fb_hline_u32@0.0.0 (wasm32-core)

- Export: `fb_hline_u32(dst: i32, len: i32, color: i32) -> i32`
- Memory: exported unshared `memory` (`min = 1`, `max = 1`, 65536 bytes, flags `0x01`)
- Guards: refuses `len == 0`, `len >u 8192`, `(dst & 3) != 0`, `dst >u 65536`, or `dst + len * 4 > 65536` with memory untouched
