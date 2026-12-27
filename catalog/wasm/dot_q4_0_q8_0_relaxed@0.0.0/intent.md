# wasm/dot_q4_0_q8_0_relaxed@0.0.0

## Purpose

Compute the exact parameter-independent pure-integer WebAssembly Relaxed SIMD (`i32x4.relaxed_dot_i8x16_i7x16_add_s`)
32-element `Q4_0 × Q8_0` block dot products `sum_{k=0..31} (q_k - 8) * x_k = sum(x_k * q_k) - 8 * sum(x_k)`,
keeping every `i7x16` operand strictly in `[0, 15]` (bit 7 guaranteed `0`) so all 4 W3C Core 3.0
`(R_idot, R_idot_add)` hardware implementations produce the exact same `0`-ULP `i32` output.
