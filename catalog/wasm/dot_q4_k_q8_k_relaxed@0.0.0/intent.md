# wasm/dot_q4_k_q8_k_relaxed@0.0.0

## Purpose

Compute the exact parameter-independent pure-integer WebAssembly Relaxed SIMD (`i32x4.relaxed_dot_i8x16_i7x16_add_s`)
256-element `Q4_K × Q8_K` weighted super-block dot products (`sum_{j=0..7} (sc[j] & 0x3f) * dot(q4_sub[j], q8_sub[j])`),
keeping every 4-bit weight in `[0, 15]` (bit 7 guaranteed `0`, pair sums in `[-3840, 3810]`) so all
4 W3C Core 3.0 `(R_idot, R_idot_add)` hardware implementations produce the exact same `0`-ULP `i32` output.
