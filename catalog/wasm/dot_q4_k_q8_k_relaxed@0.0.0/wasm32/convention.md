# Calling Convention: wasm/dot_q4_k_q8_k_relaxed@0.0.0 (wasm32-browser + relaxed-simd)

- Export: `dot_superblock_q4_k_q8_k_relaxed(qs_ptr: i32, q8_ptr: i32, sc_ptr: i32, out_ptr: i32, nsb: i32) -> i32`
- Opt-in feature: `wasm_features: ["relaxed-simd"]` (`--wasm-features relaxed-simd`)
- Memory: exported unshared `memory` (`min = 1`, `max = 1`, 65536 bytes, flags `0x01`)
- Inputs: `qs_ptr` (`nsb*128` B), `q8_ptr` (`nsb*256` B), `sc_ptr` (`nsb*8` B), `out_ptr` (`nsb*4` B, disjoint from inputs), `nsb <= 128`
- Output: `0` on success (exact `0` ULP match to `wasm/dot_q4_k_q8_k` across all 8 `(rSwizzle, rIdot, rIdotAdd)` W3C tuples), `1` untouched on invalid span/overlap
