# fmt/u64_hex_len@0.0.0

## x86_64

Return the exact number of hexadecimal digits (`1..16`) required to format an unsigned 64-bit integer `v` without leading zeros (`0` -> `1`).

- ABI: `rdi = v` (`u64`) -> `rax = digits` (`1..16`).
- Edge cases: `0`->`1`; `0xf`->`1`; `0x10`->`2`; `0xffffffff`->`8`; `0x100000000`->`9`; `0xffffffffffffffff`->`16`.

## arm64

Return the exact number of hexadecimal digits (`1..16`) required to format an unsigned 64-bit integer `v` without leading zeros (`0` -> `1`).

- ABI: `x0 = v` (`u64`) -> `x0 = digits` (`1..16`).
- Edge cases: `0`->`1`; `0xf`->`1`; `0x10`->`2`; `0xffffffff`->`8`; `0x100000000`->`9`; `0xffffffffffffffff`->`16`.

## wasm32

Return the exact number of hexadecimal digits (`1..16`) required to format an unsigned 64-bit integer `v` without leading zeros (`0` -> `1`).

- ABI: `(v: i64) -> digits: i64` (`1..16`).
- Edge cases: `0`->`1`; `0xf`->`1`; `0x10`->`2`; `0xffffffff`->`8`; `0x100000000`->`9`; `0xffffffffffffffff`->`16`.
