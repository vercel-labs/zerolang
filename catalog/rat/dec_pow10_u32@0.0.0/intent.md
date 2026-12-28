# rat/dec_pow10_u32@0.0.0

Return exact `10^exp` (`1..1000000000`) for `exp` in `0..9` (`u32`), or `0` if `exp > 9` (overflows `u32`).

- ABI: `rdi = exp` (`u32`) -> `rax = pow10` (`0..1000000000`).
- Edge cases: `0`->`1`; `3`->`1000`; `6`->`1000000`; `9`->`1000000000`; `10`->`0`.
