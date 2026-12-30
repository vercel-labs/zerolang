# rat/limb_sbb_u64@0.0.0

Single 64-bit BigInt limb subtract-with-borrow: writes `(a - b - bin) mod 2^64` (8-byte little-endian) to `out[0..8)` and returns borrow-out `0 | 1`, or returns `-1` (without modifying `out`) if `bin > 1` or `out_len < 8`.

- ABI (x86_64): `rdi=a, rsi=b, rdx=bin, rcx=out (write, span r8), r8=out_len -> rax=bout (-1|0|1)`.
- ABI (arm64): `x0=a, x1=b, x2=bin, x3=out (write, span x4), x4=out_len -> x0=bout (-1|0|1)`.
- ABI (wasm32): `(a: i64, b: i64, bin: i32, out: i32, out_len: i32) -> i32` (`-1|0|1`).
