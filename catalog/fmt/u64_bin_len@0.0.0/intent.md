# fmt/u64_bin_len@0.0.0

## x86_64

Return the exact number of binary digits (`1..64`) required to format an unsigned 64-bit integer `v` without leading zeros (`0` -> `1`).

- ABI: `rdi = v` (`u64`) -> `rax = digits` (`1..64`).
- Edge cases: `0`->`1`; `1`->`1`; `2`->`2`; `255`->`8`; `256`->`9`; `0xffffffffffffffff`->`64`.

## arm64

Return the exact number of binary digits (`1..64`) required to format an unsigned 64-bit integer `v` without leading zeros (`0` -> `1`).

- ABI: `x0 = v` (`u64`) -> `x0 = digits` (`1..64`).
- Edge cases: `0`->`1`; `1`->`1`; `2`->`2`; `255`->`8`; `256`->`9`; `0xffffffffffffffff`->`64`.

## wasm32

Return the exact number of binary digits (`1..64`) required to format an unsigned 64-bit integer `v` without leading zeros (`0` -> `1`).

- ABI: `(v: i64) -> digits: i64` (`1..64`).
- Edge cases: `0`->`1`; `1`->`1`; `2`->`2`; `255`->`8`; `256`->`9`; `0xffffffffffffffff`->`64`.
