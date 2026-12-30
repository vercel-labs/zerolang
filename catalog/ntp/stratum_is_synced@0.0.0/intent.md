# ntp/stratum_is_synced@0.0.0

## x86_64

Return `1` if `s` is a synchronized RFC 5905 NTP stratum (`1..15`), else `0`.

- ABI: `rdi = s` (`0..255`) -> `rax = synced` (`0 | 1`).

## arm64

- ABI: `x0 = s` -> `x0 = synced`.

## wasm32

- ABI: `(s: i32) -> synced: i32`.
