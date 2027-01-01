# simd/add_u32x4@0.0.0

4-lane wrapping 32-bit unsigned integer SIMD addition (`dst[i] = (a[i] + b[i]) mod 2^32`), using SSE2 `paddd`, NEON `add.4s`, and Wasm SIMD128 `i32x4.add`.

- Signature: `(dst: *mut u8, a: *const u8, b: *const u8) -> status` (16-byte spans; supports in-place `dst == a` or `dst == b`).
- Returns `0` on success. On `wasm32`, returns `1` without modifying memory if any pointer exceeds `65520`.
