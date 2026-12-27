# Calling Convention: wasm/gemm_tile_f32@0.0.0 (wasm32-browser)

- Export: `gemm_f32(a_ptr: i32, b_ptr: i32, c_ptr: i32, m: i32, n: i32, k: i32) -> i32`
- Memory: exported unshared `memory` (`min = 1`, `max = 1`, 65536 bytes, flags `0x01`)
- Inputs: `a_ptr` (`m*k` `f32`), `b_ptr` (`n*k` `f32`), `c_ptr` (`m*n` `f32`, disjoint from `a_ptr` and `b_ptr`), `m, n, k <= 128`
- Output: `0` on success (`C = A * B^T`), `1` untouched on invalid dims/span/overlap
