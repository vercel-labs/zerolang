# core-arm64/memchr_neon@0.0.0

Find the first occurrence of byte `needle` in `[buf, buf + len)` using 16-byte AArch64 NEON vector scans (`ldr q0`, `cmeq`, `shrn`, `rbit`, `clz`) with a scalar tail, returning its 0-based index or `len` if absent.

- ABI: AAPCS64 `zerolang-neon-arm64-v1` (`x0` = `buf`, `x1` = `len`, `x2` = `needle` -> `x0` = `index`).
- Clobbers `x0..x7`, `v0..v7`, and flags; preserves `x8..x30`, `sp`, and `v8..v31`.
- Code size: 96 bytes.
- Vectorized AArch64 NEON counterpart of `core/memchr_sse2@0.0.0`.
