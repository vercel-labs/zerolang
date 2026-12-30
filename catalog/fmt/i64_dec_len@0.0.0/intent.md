# fmt/i64_dec_len@0.0.0

## x86_64

Return the exact number of ASCII characters (`1..20`, including a leading `'-'` for negative values) required to format a two's-complement signed 64-bit integer `v` in decimal.

- ABI: `rdi = v` (`u64` two's-complement `i64`) -> `rax = chars` (`1..20`).
- Edge cases: `0`->`1`; `9`->`1`; `-1`->`2`; `-9`->`2`; `-10`->`3`; `INT64_MAX` (`9223372036854775807`)->`19`; `INT64_MIN` (`-9223372036854775808`)->`20`.

## arm64

Return the exact number of ASCII characters (`1..20`, including a leading `'-'` for negative values) required to format a two's-complement signed 64-bit integer `v` in decimal.

- ABI: `x0 = v` (`u64` two's-complement `i64`) -> `x0 = chars` (`1..20`).
- Edge cases: `0`->`1`; `9`->`1`; `-1`->`2`; `-9`->`2`; `-10`->`3`; `INT64_MAX`->`19`; `INT64_MIN`->`20`.

## wasm32

Return the exact number of ASCII characters (`1..20`, including a leading `'-'` for negative values) required to format a two's-complement signed 64-bit integer `v` in decimal.

- ABI: `(v: i64) -> chars: i32` (`1..20`).
- Edge cases: `0`->`1`; `9`->`1`; `-1`->`2`; `-9`->`2`; `-10`->`3`; `INT64_MAX`->`19`; `INT64_MIN`->`20`.
