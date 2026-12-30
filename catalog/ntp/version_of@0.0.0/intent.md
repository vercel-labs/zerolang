# ntp/version_of@0.0.0

## x86_64

Extract the 3-bit RFC 5905 §7.3 NTP Version Number (`(b0 >> 3) & 7`, `0..7`) from the first packet byte.

- ABI: `rdi = b0` (`0..255`) -> `rax = vn` (`0..7`).
- Edge cases: `0x00`->`0`; `0x1b` (v3)->`3`; `0x23` (v4)->`4`; `0xff`->`7`.

## arm64

Extract the 3-bit RFC 5905 §7.3 NTP Version Number (`(b0 >> 3) & 7`, `0..7`) from the first packet byte.

- ABI: `x0 = b0` (`0..255`) -> `x0 = vn` (`0..7`).
- Edge cases: `0x00`->`0`; `0x1b` (v3)->`3`; `0x23` (v4)->`4`; `0xff`->`7`.

## wasm32

Return `(b0 >> 3) & 7`.

- ABI: `(b0: i32) -> vn: i32`.
