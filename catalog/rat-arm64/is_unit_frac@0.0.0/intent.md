# rat-arm64/is_unit_frac@0.0.0

Return `1` if `n/d` is a valid unit fraction (`d > 0` and `n == 1`), else `0`.

- ABI: `x0 = n`, `x1 = d` (`u64`) -> `x0 = unit` (`0 | 1`).
- Edge cases: `1/0`->`0`; `1/1`, `1/7` -> `1`; `0/1`, `2/3` -> `0`.
