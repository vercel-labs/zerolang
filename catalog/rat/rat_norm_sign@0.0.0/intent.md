# rat/rat_norm_sign@0.0.0

Normalize the canonical sign of a signed rational `n / d` from `(sign_n, sign_d, is_zero_n, is_zero_d)` (each `0 | 1`): returns `-1` if `is_zero_d == 1` or any argument `> 1`, `0` if zero (`is_zero_n == 1`), `1` if strictly positive (`sign_n == sign_d`), or `2` if strictly negative (`sign_n != sign_d`).

- ABI (x86_64): `rdi=sign_n, rsi=sign_d, rdx=is_zero_n, rcx=is_zero_d -> rax=sign (-1|0|1|2)`.
- ABI (arm64): `x0=sign_n, x1=sign_d, x2=is_zero_n, x3=is_zero_d -> x0=sign (-1|0|1|2)`.
- ABI (wasm32): `(sign_n: i32, sign_d: i32, is_zero_n: i32, is_zero_d: i32) -> i32`.
