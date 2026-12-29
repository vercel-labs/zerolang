# rat/dec_scale_valid@0.0.0

## x86_64

Return `1` if decimal scale (`u32`) is within the Decimal128 precision cap (`0..38`), else `0`.

- ABI: `rdi = scale` (`u32`) -> `rax = valid` (`0 | 1`).
- Edge cases: `0`, `18`, `38` -> `1`; `39`, `100` -> `0`.

## arm64

Return `1` if decimal scale (`u32`) is within the Decimal128 precision cap (`0..38`), else `0`.

- ABI: `x0 = scale` (`u32`) -> `x0 = valid` (`0 | 1`).
- Edge cases: `0`, `18`, `38` -> `1`; `39`, `100` -> `0`.
