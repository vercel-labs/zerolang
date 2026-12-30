# ntp/mode_is_valid@0.0.0

## x86_64

Return `1` if `mode` is a defined RFC 5905 NTP association mode (`1..7`), else `0`.

- ABI: `rdi = mode` (`0..255`) -> `rax = valid` (`0 | 1`).

## arm64

- ABI: `x0 = mode` -> `x0 = valid`.

## wasm32

- ABI: `(mode: i32) -> valid: i32`.
