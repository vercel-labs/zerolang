# fmt/u32_dec_len@0.0.0

## x86_64

Return the exact number of decimal digits (`1..10`) required to format an unsigned 32-bit integer `v` without leading zeros (`0` -> `1`).

- ABI: `rdi = v` (`u32`) -> `rax = digits` (`1..10`).
- Edge cases: `0`, `9`->`1`; `10`, `99`->`2`; `999`->`3`; `1000`->`4`; `999999999`->`9`; `1000000000`, `4294967295`->`10`.

## arm64

Return the exact number of decimal digits (`1..10`) required to format an unsigned 32-bit integer `v` without leading zeros (`0` -> `1`).

- ABI: `x0 = v` (`u32`) -> `x0 = digits` (`1..10`).
- Edge cases: `0`, `9`->`1`; `10`, `99`->`2`; `999`->`3`; `1000`->`4`; `999999999`->`9`; `1000000000`, `4294967295`->`10`.

## wasm32

Return the exact number of decimal digits (`1..10`) required to format an unsigned 32-bit integer `v` without leading zeros (`0` -> `1`).

- ABI: `(v: i32) -> digits: i32` (`1..10`).
- Edge cases: `0`, `9`->`1`; `10`, `99`->`2`; `999`->`3`; `1000`->`4`; `999999999`->`9`; `1000000000`, `4294967295`->`10`.
