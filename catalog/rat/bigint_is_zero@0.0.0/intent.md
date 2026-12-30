# rat/bigint_is_zero@0.0.0

Return `1` if every byte of the little-endian unsigned BigInt `[a, a + len)` is `0x00` (including `len == 0`), else `0`.

- ABI (x86_64): `rdi = a` (readable, span `rsi`), `rsi = len` -> `rax = is_zero` (`0 | 1`).
- ABI (arm64): `x0 = a` (readable, span `x1`), `x1 = len` -> `x0 = is_zero` (`0 | 1`).
- ABI (wasm32): `(a: i32, len: i32) -> i32` (`0 | 1`).
