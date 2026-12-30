# ntp/mode_of@0.0.0

## x86_64

Extract the 3-bit RFC 5905 §7.3 NTP Association Mode (`b0 & 7`, `0..7`) from the first packet byte.

- ABI: `rdi = b0` (`0..255`) -> `rax = mode` (`0..7`).
- Edge cases: `0x20`->`0`; `0x23` (client)->`3`; `0x24` (server)->`4`; `0xe7`->`7`.

## arm64

Extract the 3-bit RFC 5905 §7.3 NTP Association Mode (`b0 & 7`, `0..7`) from the first packet byte.

- ABI: `x0 = b0` (`0..255`) -> `x0 = mode` (`0..7`).
- Edge cases: `0x20`->`0`; `0x23` (client)->`3`; `0x24` (server)->`4`; `0xe7`->`7`.

## wasm32

Return `b0 & 7`.

- ABI: `(b0: i32) -> mode: i32`.
