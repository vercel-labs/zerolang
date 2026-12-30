# rat/bigint_cmp@0.0.0

Compare two arbitrary-precision little-endian unsigned BigInts `[a, a + len)` and `[b, b + len)`: returns `0` if `a < b`, `1` if `a == b`, or `2` if `a > b`.

- ABI (x86_64): `rdi = a` (read, span `rdx`), `rsi = b` (read, span `rdx`), `rdx = len` -> `rax = ord` (`0 | 1 | 2`).
- ABI (arm64): `x0 = a` (read, span `x2`), `x1 = b` (read, span `x2`), `x2 = len` -> `x0 = ord` (`0 | 1 | 2`).
- ABI (wasm32): `(a: i32, b: i32, len: i32) -> i32` (`0 | 1 | 2`).
