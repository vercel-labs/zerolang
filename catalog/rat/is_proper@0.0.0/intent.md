# rat/is_proper@0.0.0

## x86_64

Return `1` if unsigned fraction `n/d` is proper (`n < d`, which also implies `d > 0`), else `0`.

- ABI: `rdi = n`, `rsi = d` (`u64`) -> `rax = proper` (`0 | 1`).
- Edge cases: `0/0`->`0`; `0/5`->`1`; `3/5`->`1`; `5/5`->`0`; `7/5`->`0`.

## arm64

Return `1` if unsigned fraction `n/d` is proper (`n < d`, which also implies `d > 0`), else `0`.

- ABI: `x0 = n`, `x1 = d` (`u64`) -> `x0 = proper` (`0 | 1`).
- Edge cases: `0/0`->`0`; `0/5`->`1`; `3/5`->`1`; `5/5`->`0`; `7/5`->`0`.
