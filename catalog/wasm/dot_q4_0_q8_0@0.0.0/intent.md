# wasm/dot_q4_0_q8_0@0.0.0

## Purpose

Compute the exact pure-integer SIMD128 row-level `Q4_0 × Q8_0` block dot products for quantized
LLM inference in WebAssembly, writing one exact `i32` sum per 32-element block into `out_ptr` so a
float epilogue can apply `f16` block scales in upstream accumulation order without bit-level drift.

## Behavior

On each call `dot_row_q4_0_q8_0(w_ptr, x_ptr, out_ptr, nb)`:

1. If `nb == 0`, returns `0` without writing memory.
2. Validates `nb <= 1024`, full byte spans (`w_ptr + nb*18 <= 65536`, `x_ptr + nb*34 <= 65536`,
   `out_ptr + nb*4 <= 65536`), and non-overlap between `out` and both `w` and `x`; returns `1`
   before any write on violation.
3. For each block `b` in `0 .. nb - 1`, unpacks the 16 packed `Q4_0` bytes at `w_ptr + b*18 + 2`
   (low nibbles = elements `0..15`, high nibbles = elements `16..31`, bias `-8`) and computes the
   exact signed 32-bit dot product against the 32 signed `i8` activations at `x_ptr + b*34 + 2`
   using fixed SIMD128 (`i32x4.dot_i16x8_s`), storing the `i32` sum at `out_ptr + b*4`.
4. Returns `0`.

## Non-goals

- Does not multiply by the `f16` block scales at `+0` of each `Q4_0`/`Q8_0` block; float scaling
  stays in the caller epilogue so this routine remains pure integer.
