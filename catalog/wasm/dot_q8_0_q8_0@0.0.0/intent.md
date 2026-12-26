# wasm/dot_q8_0_q8_0@0.0.0

## Purpose

Compute the exact pure-integer Fixed SIMD128 row-level `Q8_0 × Q8_0` block dot products for
quantized LLM inference in WebAssembly, writing one exact `i32` sum per 32-element block into
`out_ptr`. Uses fixed `i32x4.dot_i16x8_s` rather than sign-folding tricks so both `-128` edge
cases (`w = -128` and `w = -1, x = -128`) produce bit-exact results with zero overflow.

## Behavior

On each call `dot_row_q8_0_q8_0(w_ptr, x_ptr, out_ptr, nb)`:

1. If `nb == 0`, returns `0` without writing memory.
2. Validates `nb <= 1024`, full byte spans (`w_ptr + nb*34 <= 65536`, `x_ptr + nb*34 <= 65536`,
   `out_ptr + nb*4 <= 65536`), and non-overlap between `out` and both `w` and `x`; returns `1`
   before any write on violation.
3. For each block `b` in `0 .. nb - 1`, loads the 32 signed `i8` weights at `w_ptr + b*34 + 2`
   and 32 signed `i8` activations at `x_ptr + b*34 + 2`, computes the exact signed 32-bit dot
   product via `i16x8.extend_{low,high}_i8x16_s` + `i32x4.dot_i16x8_s`, and stores the `i32` sum
   at `out_ptr + b*4`.
4. Returns `0`.

## Non-goals

- Does not multiply by the `f16` block scales at `+0`; float scaling stays in the caller epilogue.
