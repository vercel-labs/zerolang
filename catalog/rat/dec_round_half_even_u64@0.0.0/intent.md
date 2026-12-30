# rat/dec_round_half_even_u64@0.0.0

IEEE 754-2008 Banker's rounding (round-half-to-even) increment decision for `(q, rem, div)` (`u64`): returns `1` if `q` should increment (`rem > div - rem`, or `rem == div - rem` and `q` is odd), `0` if `q` stays unchanged, or `-1` if `div == 0` or `rem >= div`. Overflow-free for all `u64` values.

- ABI (x86_64): `rdi = q`, `rsi = rem`, `rdx = div` -> `rax = inc` (`-1`, `0`, or `1`).
- ABI (arm64): `x0 = q`, `x1 = rem`, `x2 = div` -> `x0 = inc` (`-1`, `0`, or `1`).
- ABI (wasm32): `(q: i64, rem: i64, div: i64) -> i32` (`-1`, `0`, or `1`).
