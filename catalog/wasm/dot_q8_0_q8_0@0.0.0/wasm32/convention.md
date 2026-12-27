# Calling Convention: wasm/dot_q8_0_q8_0@0.0.0 (wasm32-browser)

- Export: `dot_row_q8_0_q8_0(w_ptr: i32, x_ptr: i32, out_ptr: i32, nb: i32) -> i32`
- Memory: exported unshared `memory` (`min = 1`, `max = 1`, 65536 bytes, flags `0x01`)
- Inputs: `w_ptr` (`nb` × 34-byte `Q8_0` blocks), `x_ptr` (`nb` × 34-byte `Q8_0` blocks), `out_ptr` (`nb` × 4-byte `i32` sums), `nb <= 1024`; `out` must not overlap `w` or `x`
- Output: `0` on success (`out[b]` holds exact `i32` dot product for block `b`), or `1` with memory untouched on invalid span/overlap
