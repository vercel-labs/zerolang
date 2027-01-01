# simd/sub_u16x8@0.0.0

8-lane wrapping 16-bit unsigned integer SIMD subtraction (`dst[i] = (a[i] - b[i]) mod 2^16`), using SSE2 `psubw`, NEON `sub.8h`, and Wasm SIMD128 `i16x8.sub`.

- Signature: `(dst: *mut u8, a: *const u8, b: *const u8) -> status` (16-byte spans; supports in-place `dst == a` or `dst == b`).
- Returns `0` on success. On `wasm32`, returns `1` without modifying memory if any pointer exceeds `65520`.
