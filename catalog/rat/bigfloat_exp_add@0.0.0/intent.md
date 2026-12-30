# rat/bigfloat_exp_add@0.0.0

Checked biased binary exponent addition for arbitrary-precision `BigFloat` (bias `2^30 = 1073741824`, valid biased exponent `0..2147483647` encoding signed exponent `[-2^30, 2^30 - 1]`): returns `e1 + e2 - 1073741824` (`0..2147483647`), or `-1` on underflow (`e1 + e2 < 1073741824`), or `-2` on overflow (`e1 + e2 - 1073741824 > 2147483647`).

- ABI (x86_64): `rdi = e1`, `rsi = e2` (`0..2147483647`) -> `rax = exp` (`-2`, `-1`, or `0..2147483647`).
- ABI (arm64): `x0 = e1`, `x1 = e2` (`0..2147483647`) -> `x0 = exp` (`-2`, `-1`, or `0..2147483647`).
- ABI (wasm32): `(e1: i32, e2: i32) -> i32` (`-2`, `-1`, or `0..2147483647`).
