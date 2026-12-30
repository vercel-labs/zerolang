# fmt/u64_oct_len@0.0.0

## x86_64

Return the exact number of octal digits (`1..22`) required to format an unsigned 64-bit integer `v` without leading zeros (`0` -> `1`).

- ABI: `rdi = v` (`u64`) -> `rax = digits` (`1..22`).
- Edge cases: `0`->`1`; `7`->`1`; `8`->`2`; `63`->`2`; `64`->`3`; `0x7fffffffffffffff`->`21`; `0x8000000000000000`->`22`; `0xffffffffffffffff`->`22`.

## arm64

Return the exact number of octal digits (`1..22`) required to format an unsigned 64-bit integer `v` without leading zeros (`0` -> `1`).

- ABI: `x0 = v` (`u64`) -> `x0 = digits` (`1..22`).
- Edge cases: `0`->`1`; `7`->`1`; `8`->`2`; `63`->`2`; `64`->`3`; `0x7fffffffffffffff`->`21`; `0x8000000000000000`->`22`; `0xffffffffffffffff`->`22`.

## wasm32

Return the exact number of octal digits (`1..22`) required to format an unsigned 64-bit integer `v` without leading zeros (`0` -> `1`).

- ABI: `(v: i64) -> digits: i64` (`1..22`).
- Edge cases: `0`->`1`; `7`->`1`; `8`->`2`; `63`->`2`; `64`->`3`; `0x7fffffffffffffff`->`21`; `0x8000000000000000`->`22`; `0xffffffffffffffff`->`22`.
