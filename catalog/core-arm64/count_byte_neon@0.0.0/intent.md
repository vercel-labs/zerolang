# core-arm64/count_byte_neon@0.0.0

Count occurrences of byte `needle` in `[buf, buf + len)` using 16-byte AArch64 NEON `cmeq` + `ushr #7` + `addv` horizontal byte sums with a scalar tail.

- ABI: AAPCS64 `zerolang-neon-arm64-v1` (`x0` = `buf`, `x1` = `len`, `x2` = `needle` -> `x0` = `count`).
- Clobbers `x0..x7`, `v0..v7`, and flags; preserves `x8..x30`, `sp`, and `v8..v31`.
- Code size: 192 bytes.
- Vectorized AArch64 NEON counterpart of `core/memchr_sse2@0.0.0`.
