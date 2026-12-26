# Calling Convention: wasm/dot_q4_0_q8_0_relaxed@0.0.0 (wasm32-browser + relaxed-simd)

- Export: `dot_row_q4_0_q8_0_relaxed(w_ptr: i32, x_ptr: i32, out_ptr: i32, nb: i32) -> i32`
- Opt-in feature: `wasm_features: ["relaxed-simd"]` (`--wasm-features relaxed-simd`)
- Memory: exported unshared `memory` (`min = 1`, `max = 1`, 65536 bytes, flags `0x01`)
- Inputs: `w_ptr` (`nb*16` B), `x_ptr` (`nb*32` B), `out_ptr` (`nb*4` B, disjoint from inputs), `nb <= 1024`
- Output: `0` on success (exact `0` ULP match to `wasm/dot_q4_0_q8_0` across all 8 `(rSwizzle, rIdot, rIdotAdd)` W3C tuples), `1` untouched on invalid span/overlap
