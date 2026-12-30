# ntp/leap_of@0.0.0

## x86_64

Extract the 2-bit RFC 5905 §7.3 NTP Leap Indicator (`(b0 >> 6) & 3`, `0..3`) from the first packet byte.

- ABI: `rdi = b0` (`0..255`) -> `rax = li` (`0..3`).
- Edge cases: `0x23` (LI=0)->`0`; `0x63` (LI=1)->`1`; `0xa3` (LI=2)->`2`; `0xe3` (LI=3 unsync)->`3`.

## arm64

Extract the 2-bit RFC 5905 §7.3 NTP Leap Indicator (`(b0 >> 6) & 3`, `0..3`) from the first packet byte.

- ABI: `x0 = b0` (`0..255`) -> `x0 = li` (`0..3`).
- Edge cases: `0x23` (LI=0)->`0`; `0x63` (LI=1)->`1`; `0xa3` (LI=2)->`2`; `0xe3` (LI=3 unsync)->`3`.

## wasm32

Return `(b0 >> 6) & 3`.

- ABI: `(b0: i32) -> li: i32`.
