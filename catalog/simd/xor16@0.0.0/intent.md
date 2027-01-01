# simd/xor16@0.0.0

128-bit SIMD bitwise XOR over 16 bytes (`dst[0..16) = a[0..16) ^ b[0..16)`), using SSE2 `pxor`, NEON `eor.16b`, and Wasm SIMD128 `v128.xor`.

- Signature: `(dst: *mut u8, a: *const u8, b: *const u8) -> status` (16-byte spans; supports in-place `dst == a` or `dst == b`).
- Returns `0` on success. On `wasm32`, returns `1` without modifying memory if any pointer exceeds `65520`.
