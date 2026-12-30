# log/level_filter@0.0.0

## x86_64

Return `1` if `event_level >= min_level` (unsigned 64-bit structured log severity comparison), else `0`.

- ABI: `rdi = event_level` (`u64`), `rsi = min_level` (`u64`) -> `rax = allowed` (`0 | 1`).
- Standard ordered severity scale example: `0=TRACE`, `10=DEBUG`, `20=INFO`, `30=WARN`, `40=ERROR`, `50=FATAL`.

## arm64

Return `1` if `event_level >= min_level` (unsigned 64-bit structured log severity comparison), else `0`.

- ABI: `x0 = event_level` (`u64`), `x1 = min_level` (`u64`) -> `x0 = allowed` (`0 | 1`).

## wasm32

Return `1` if `event_level >= min_level` (unsigned 64-bit), else `0`.

- ABI: `export "level_filter" (event_level: i64, min_level: i64) -> i64` (`0 | 1`).
