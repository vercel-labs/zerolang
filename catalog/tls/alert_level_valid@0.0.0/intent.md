# tls/alert_level_valid@0.0.0

## x86_64

Return `1` if `lvl` (`0..255`) is a valid RFC 8446 / 5246 TLS AlertLevel (`1`=warning, `2`=fatal), else `0`.

- ABI: `rdi = lvl` (`0..255`) -> `rax = valid` (`0 | 1`).
- Edge cases: `0`->`0`; `1`->`1`; `2`->`1`; `3`, `255`->`0`.

## arm64

Return `1` if `lvl` (`0..255`) is a valid RFC 8446 / 5246 TLS AlertLevel (`1`=warning, `2`=fatal), else `0`.

- ABI: `x0 = lvl` (`0..255`) -> `x0 = valid` (`0 | 1`).
- Edge cases: `0`->`0`; `1`->`1`; `2`->`1`; `3`, `255`->`0`.
