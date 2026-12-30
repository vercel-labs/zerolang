# zip/bomb_ratio_ok@0.0.0

Zip-bomb expansion-ratio safety guard: return `1` if `uncomp <= max_uncomp` and (`uncomp == 0` or (`comp > 0` and `u64(uncomp) <= u64(comp) * u64(max_ratio)` with no overflow)), else `0`.

- ABI (x86_64): `rdi = comp` (`u32`), `rsi = uncomp` (`u32`), `rdx = max_ratio` (`1..65535`), `rcx = max_uncomp` (`u32`) -> `rax = ok` (`0 | 1`).
- ABI (arm64): `x0 = comp`, `x1 = uncomp`, `x2 = max_ratio`, `x3 = max_uncomp` -> `x0 = ok` (`0 | 1`).
- ABI (wasm32): `(comp: i32, uncomp: i32, max_ratio: i32, max_uncomp: i32) -> i32` (`0 | 1`).
