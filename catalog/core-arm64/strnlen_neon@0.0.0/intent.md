# core-arm64/strnlen_neon@0.0.0

Bounded NUL-terminated string length of `[buf, buf + max_len)` using 16-byte AArch64 NEON `cmeq #0` + `shrn` + `rbit`/`clz` scans with a scalar tail, returning the index of the first `0x00` byte or `max_len`.

- ABI: AAPCS64 `zerolang-neon-arm64-v1` (`x0` = `buf`, `x1` = `max_len` -> `x0` = `len`).
- Clobbers `x0..x7`, `v0..v7`, and flags; preserves `x8..x30`, `sp`, and `v8..v31`.
- Code size: 84 bytes.
- Vectorized AArch64 NEON counterpart of `core/strnlen_sse2@0.0.0`.
