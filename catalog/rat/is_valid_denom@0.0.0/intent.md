# rat/is_valid_denom@0.0.0

## x86_64

Return `1` if rational denominator `d != 0` (`u64`), else `0`.

- ABI: `rdi = d` (`u64`) -> `rax = valid` (`0 | 1`).
- Edge cases: `0`->`0`; `1`, `u64::MAX` -> `1`.

## arm64

Return `1` if rational denominator `d != 0` (`u64`), else `0`.

- ABI: `x0 = d` (`u64`) -> `x0 = valid` (`0 | 1`).
- Edge cases: `0`->`0`; `1`, `u64::MAX` -> `1`.
