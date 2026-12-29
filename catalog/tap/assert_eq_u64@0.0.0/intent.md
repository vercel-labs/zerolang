# tap/assert_eq_u64@0.0.0

## x86_64

Return `1` if `actual == expected` (`u64`), else `0`.

- ABI: `rdi = actual` (`u64`), `rsi = expected` (`u64`) -> `rax = ok` (`0 | 1`).
- Edge cases: equal `0`->`1`; equal `u64::MAX`->`1`; differing by 1 -> `0`.

## arm64

Return `1` if `actual == expected` (`u64`), else `0`.

- ABI: `x0 = actual` (`u64`), `x1 = expected` (`u64`) -> `x0 = ok` (`0 | 1`).
- Edge cases: equal `0`->`1`; equal `u64::MAX`->`1`; differing by 1 -> `0`.
