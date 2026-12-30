# rat/bigint_mul_u8@0.0.0

Arbitrary-precision little-endian unsigned BigInt × scalar byte multiply-accumulate: computes `dst[0..len) = a[0..len) * m + cin` (`m`, `cin` in `0..255`) and returns the 8-bit carry-out (`0..255`), or `-1` (without modifying `dst`) if `m > 255` or `cin > 255`.

- ABI (x86_64): `rdi=a (read, len rdx), rsi=dst (write, len rdx), rdx=len, rcx=m, r8=cin -> rax=cout (-1 or 0..255)`.
- ABI (arm64): `x0=a, x1=dst, x2=len, x3=m, x4=cin -> x0=cout (-1 or 0..255)`.
- ABI (wasm32): `(a: i32, dst: i32, len: i32, m: i32, cin: i32) -> i32` (`-1` or `0..255`).
