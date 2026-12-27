# core-arm64/memcmp_neon@0.0.0

Lexicographically compare `[a, a + len)` and `[b, b + len)` using 16-byte AArch64 NEON `eor`+`umaxv` block scans with a bytewise refinement/tail loop, returning `0` if equal or `(u8)a[i] - (u8)b[i]` at the first mismatch.

- ABI: AAPCS64 `zerolang-neon-arm64-v1` (`x0` = `a`, `x1` = `b`, `x2` = `len` -> `x0` = `diff`).
- Clobbers `x0..x7`, `v0..v7`, and flags; preserves `x8..x30`, `sp`, and `v8..v31`.
- Code size: 128 bytes.
- Vectorized AArch64 NEON counterpart of `core/memcmp_sse2@0.0.0`.
