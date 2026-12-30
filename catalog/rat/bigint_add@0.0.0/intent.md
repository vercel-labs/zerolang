# rat/bigint_add@0.0.0

Arbitrary-precision little-endian unsigned BigInt addition with carry-in: computes `dst[0..len) = a[0..len) + b[0..len) + cin` (`cin` in `0 | 1`) and returns carry-out `0 | 1`, or `-1` (without modifying `dst`) if `cin > 1`.

- ABI (x86_64): `rdi=a (read, len rcx), rsi=b (read, len rcx), rdx=dst (write, len rcx), rcx=len, r8=cin -> rax=cout (-1|0|1)`.
- ABI (arm64): `x0=a, x1=b, x2=dst, x3=len, x4=cin -> x0=cout (-1|0|1)`.
- ABI (wasm32): `(a: i32, b: i32, dst: i32, len: i32, cin: i32) -> i32` (`-1|0|1`).
