# rat/bigint_shr1@0.0.0

Arbitrary-precision little-endian unsigned BigInt 1-bit right shift: computes `dst[0..len) = (a[0..len) >> 1) | (cin << (8 * len - 1))` (`cin` in `0 | 1`) and returns the shifted-out LSB `0 | 1`, or `-1` (without modifying `dst`) if `cin > 1`.

- ABI (x86_64): `rdi=a (read, len rdx), rsi=dst (write, len rdx), rdx=len, rcx=cin -> rax=cout (-1|0|1)`.
- ABI (arm64): `x0=a, x1=dst, x2=len, x3=cin -> x0=cout (-1|0|1)`.
- ABI (wasm32): `(a: i32, dst: i32, len: i32, cin: i32) -> i32` (`-1|0|1`).
