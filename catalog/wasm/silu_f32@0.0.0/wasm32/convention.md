# Calling Convention: wasm/silu_f32@0.0.0 (wasm32-browser)

- Export: `silu_f32(src: i32, dst: i32, n: i32) -> i32`
- Memory: exported unshared `memory` (`min = 1`, `max = 1`, 65536 bytes, flags `0x01`)
- Inputs: `src` and `dst` (`n` × `f32` bytes), `n <= 8192`; `dst == src` (exact in-place) allowed, partial overlap refused
- Output: `0` on success, `1` with memory untouched on invalid span/overlap
