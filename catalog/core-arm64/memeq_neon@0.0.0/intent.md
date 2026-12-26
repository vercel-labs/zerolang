# core-arm64/memeq_neon@0.0.0

Test bytewise equality of `[a, a + len)` and `[b, b + len)` using 16-byte AArch64 NEON `eor` + `umaxv` block checks with a scalar tail, returning `1` if equal or `0` otherwise.

- ABI: AAPCS64 `zerolang-neon-arm64-v1` (`x0` = `a`, `x1` = `b`, `x2` = `len` -> `x0` = `equal`).
- Clobbers `x0..x7`, `v0..v7`, and flags; preserves `x8..x30`, `sp`, and `v8..v31`.
- Code size: 96 bytes.
- Vectorized AArch64 NEON counterpart of `core/memcmp_sse2@0.0.0`.
