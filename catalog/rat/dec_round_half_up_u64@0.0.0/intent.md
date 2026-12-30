# rat/dec_round_half_up_u64@0.0.0

Round-half-away-from-zero (financial rounding) increment decision for `(rem, div)` (`u64`): returns `1` if `rem >= div - rem`, `0` if `rem < div - rem`, or `-1` if `div == 0` or `rem >= div`. Overflow-free for all `u64` values.

- ABI (x86_64): `rdi = rem`, `rsi = div` -> `rax = inc` (`-1`, `0`, or `1`).
- ABI (arm64): `x0 = rem`, `x1 = div` -> `x0 = inc` (`-1`, `0`, or `1`).
- ABI (wasm32): `(rem: i64, div: i64) -> i32` (`-1`, `0`, or `1`).
