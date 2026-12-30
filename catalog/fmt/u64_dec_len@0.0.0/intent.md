# fmt/u64_dec_len@0.0.0

## x86_64

Return the exact number of decimal digits (`1..20`) required to format an unsigned 64-bit integer `v` without leading zeros (`0` -> `1`).

- ABI: `rdi = v` (`u64`) -> `rax = digits` (`1..20`).
- Edge cases: `0`->`1`; `9`->`1`; `10`->`2`; `999999999`->`9`; `1000000000`->`10`; `9999999999999999999`->`19`; `10000000000000000000`->`20`; `18446744073709551615`->`20`.

## arm64

Return the exact number of decimal digits (`1..20`) required to format an unsigned 64-bit integer `v` without leading zeros (`0` -> `1`).

- ABI: `x0 = v` (`u64`) -> `x0 = digits` (`1..20`).
- Edge cases: `0`->`1`; `9`->`1`; `10`->`2`; `999999999`->`9`; `1000000000`->`10`; `9999999999999999999`->`19`; `10000000000000000000`->`20`; `18446744073709551615`->`20`.

## wasm32

Return the exact number of decimal digits (`1..20`) required to format an unsigned 64-bit integer `v` without leading zeros (`0` -> `1`).

- ABI: `(v: i64) -> digits: i32` (`1..20`).
- Edge cases: `0`->`1`; `9`->`1`; `10`->`2`; `999999999`->`9`; `1000000000`->`10`; `9999999999999999999`->`19`; `10000000000000000000`->`20`; `18446744073709551615`->`20`.
