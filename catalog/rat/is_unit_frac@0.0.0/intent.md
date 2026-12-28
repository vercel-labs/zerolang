# rat/is_unit_frac@0.0.0

Return `1` if `n/d` is a valid unit fraction (`d > 0` and `n == 1`), else `0`.

- ABI: `rdi = n`, `rsi = d` (`u64`) -> `rax = unit` (`0 | 1`).
- Edge cases: `1/0`->`0`; `1/1`, `1/7` -> `1`; `0/1`, `2/3` -> `0`.
