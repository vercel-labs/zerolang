# Calling Convention: wasm/dot_q4_0_q8_0_relaxed@0.0.0 (wasm32-browser + relaxed-simd)

- Export: `dot_row_q4_0_q8_0_relaxed(w_ptr: i32, x_ptr: i32, out_ptr: i32, nb: i32) -> i32`
- Opt-in feature: `wasm_features: ["relaxed-simd"]` (`--wasm-features relaxed-simd`)
- Memory: exported unshared `memory` (`min = 1`, `max = 1`, 65536 bytes, flags `0x01`)
- Inputs: `w_ptr` (`nb` × 18-byte `Q4_0` blocks: 2-byte `f16` scale + 16-byte nibbles), `x_ptr` (`nb` × 34-byte `Q8_0` blocks: 2-byte `f16` scale + 32-byte signed `i8`), `out_ptr` (`nb` × 4-byte `i32` sums, disjoint from inputs), `nb <= 1024`
- Output: `0` on success (drop-in exact `0`-ULP match to `wasm/dot_q4_0_q8_0` on identical `Q4_0`/`Q8_0` buffers across all 8 `(rSwizzle, rIdot, rIdotAdd)` W3C tuples), `1` untouched on invalid span/overlap
