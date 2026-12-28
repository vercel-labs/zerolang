# tap/assert_eq_u64@0.0.0

Return `1` if `actual == expected` (`u64`), else `0`.

- ABI: `rdi = actual` (`u64`), `rsi = expected` (`u64`) -> `rax = ok` (`0 | 1`).
- Edge cases: equal `0`->`1`; equal `u64::MAX`->`1`; differing by 1 -> `0`.
