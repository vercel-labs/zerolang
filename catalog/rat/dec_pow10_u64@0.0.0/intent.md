# rat/dec_pow10_u64@0.0.0

Return exact `10^exp` (`1..10000000000000000000`) as an unsigned 64-bit integer for `exp` in `0..19` (`u32`), or `0` if `exp > 19` (overflows `u64`).

- ABI (x86_64): `rdi = exp` (`u32`) -> `rax = pow10` (`u64`).
- ABI (arm64): `x0 = exp` (`u32`) -> `x0 = pow10` (`u64`).
- ABI (wasm32): `(exp: i32) -> i64`.
