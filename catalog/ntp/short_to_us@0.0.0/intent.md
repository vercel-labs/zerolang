# ntp/short_to_us@0.0.0

## x86_64

Convert a 32-bit RFC 5905 §6 NTP Short Format (16.16 fixed-point seconds, used for Root Delay / Root Dispersion) to microseconds: `((u64)raw * 1_000_000) >> 16`.

- ABI: `rdi = raw` (`u32`) -> `rax = us` (`u64`).

## arm64

- ABI: `x0 = raw` -> `x0 = us`.

## wasm32

- ABI: `(raw: i32) -> us: i64`.
