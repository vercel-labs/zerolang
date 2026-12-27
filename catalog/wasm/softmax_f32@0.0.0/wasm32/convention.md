# Calling Convention: wasm/softmax_f32@0.0.0 (wasm32-browser)

- Export: `softmax_f32(src: i32, dst: i32, n: i32) -> i32`
- Memory: exported unshared `memory` (`min = 1`, `max = 1`, 65536 bytes, flags `0x01`)
- Inputs: `src` and `dst` (`n` × `f32`), `n <= 8192`; `dst == src` allowed, partial overlap refused
- Output: `0` on success (all-masked `-Inf` rows write deterministic `0.0` with zero `NaN`), or `1` untouched on invalid span/overlap
