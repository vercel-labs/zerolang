# fmt/hex_byte_pair@0.0.0

## x86_64

Format byte `b` (`0..255`) as two ASCII hexadecimal digits packed into a 16-bit little-endian value `(lo_ascii << 8) | hi_ascii` (`upper == 0` lowercase, `upper != 0` uppercase).

- ABI: `rdi = b` (`0..255`), `rsi = upper` (`u64`) -> `rax = pair` (`u16` in `0..65535`).
- Edge cases: `(0x00, 0)`->`0x3030`; `(0x5a, 0)`->`0x6135`; `(0x5a, 1)`->`0x4135`; `(0xff, 0)`->`0x6666`; `(0xff, 1)`->`0x4646`.

## arm64

Format byte `b` (`0..255`) as two ASCII hexadecimal digits packed into a 16-bit little-endian value `(lo_ascii << 8) | hi_ascii` (`upper == 0` lowercase, `upper != 0` uppercase).

- ABI: `x0 = b` (`0..255`), `x1 = upper` (`u64`) -> `x0 = pair` (`u16` in `0..65535`).
- Edge cases: `(0x00, 0)`->`0x3030`; `(0x5a, 0)`->`0x6135`; `(0x5a, 1)`->`0x4135`; `(0xff, 0)`->`0x6666`; `(0xff, 1)`->`0x4646`.

## wasm32

Format byte `b` (`0..255`) as two ASCII hexadecimal digits packed into a 16-bit little-endian value `(lo_ascii << 8) | hi_ascii` (`upper == 0` lowercase, `upper != 0` uppercase).

- ABI: `(b: i32, upper: i32) -> pair: i32` (`0..65535`).
- Edge cases: `(0x00, 0)`->`0x3030`; `(0x5a, 0)`->`0x6135`; `(0x5a, 1)`->`0x4135`; `(0xff, 0)`->`0x6666`; `(0xff, 1)`->`0x4646`.
