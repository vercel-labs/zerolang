# tap-arm64/assert_eq_u64@0.0.0

Return `1` if `actual == expected` (`u64`), else `0`.

- ABI: `x0 = actual` (`u64`), `x1 = expected` (`u64`) -> `x0 = ok` (`0 | 1`).
- Edge cases: equal `0`->`1`; equal `u64::MAX`->`1`; differing by 1 -> `0`.
