# ntp/is_sync_leap@0.0.0

## x86_64

Return `1` if RFC 5905 Leap Indicator is synchronized (`LI != 3`, i.e., `b0 < 0xc0`), else `0`.

- ABI: `rdi = b0` (`0..255`) -> `rax = synced` (`0 | 1`).

## arm64

- ABI: `x0 = b0` -> `x0 = synced`.

## wasm32

- ABI: `(b0: i32) -> synced: i32`.
