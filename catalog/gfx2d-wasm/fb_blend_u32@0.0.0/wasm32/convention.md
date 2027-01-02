# Calling Convention: gfx2d-wasm/fb_blend_u32@0.0.0 (wasm32-core)

- Export: `fb_blend_u32(dst: i32, src: i32, alpha: i32) -> i32`
- Memory: exported unshared `memory` (`min = 1`, `max = 1`, 65536 bytes, flags `0x01`), never accessed
- Behavior: `alpha == 0` returns `dst`; `alpha >=u 255` returns `src`; otherwise blends R, G, B with `(dst*(256-a) + src*a) >>u 8` and clears bits 24..31
