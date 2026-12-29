# tap/fault_should_inject@0.0.0

## x86_64

Return `1` if `period` (`u32`) is a power of two (`>= 1`) and `(step & (period - 1)) == 0` for deterministic periodic fault injection, else `0`.

- ABI: `rdi = step`, `rsi = period` (`u32`) -> `rax = inject` (`0 | 1`).
- Edge cases: `period == 0` (disabled) -> `0`; non-power-of-two `period == 3` -> `0`; `period == 1` -> `1`; `(16, 8)` -> `1`; `(17, 8)` -> `0`.

## arm64

Return `1` if `period` (`u32`) is a power of two (`>= 1`) and `(step & (period - 1)) == 0` for deterministic periodic fault injection, else `0`.

- ABI: `x0 = step`, `x1 = period` (`u32`) -> `x0 = inject` (`0 | 1`).
- Edge cases: `period == 0` (disabled) -> `0`; non-power-of-two `period == 3` -> `0`; `period == 1` -> `1`; `(16, 8)` -> `1`; `(17, 8)` -> `0`.
