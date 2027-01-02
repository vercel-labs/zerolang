# Calling Convention: img-wasm/bloom_thresh_vec4@0.0.0 (wasm32-core)

- Export: `bloom_thresh_vec4(src: i32, dst: i32, threshold: f32, knee: f32) -> i32`
- Memory: exported unshared `memory` (`min = 1`, `max = 1`, 65536 bytes, flags `0x01`)
- Output: `0` on success with lane 3 cleared to `0.0`; `1` with memory untouched on out-of-bounds offset
