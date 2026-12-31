# json/skip_ws@0.0.0

## x86_64

Skip leading RFC 8259 JSON whitespace bytes (`0x20`, `0x09`, `0x0A`, `0x0D`) in `[buf, buf + len)` and return the 0-based byte offset of the first non-whitespace byte, or `len` if all bytes are whitespace.

## arm64

Skip leading RFC 8259 JSON whitespace bytes (`0x20`, `0x09`, `0x0A`, `0x0D`) in `[buf, buf + len)` and return the 0-based byte offset of the first non-whitespace byte, or `len` if all bytes are whitespace.

- ABI: AAPCS64 `zerolang-leaf-arm64-v1` (`x0` = `buf`, `x1` = `len` -> `x0` = `offset`).
- Clobbers `x0..x7` and flags; preserves `x8..x30` and `sp`.
- Code size: 72 bytes.
- Parity counterpart of `json/skip_ws@0.0.0`.

## wasm32

Skip leading RFC 8259 JSON whitespace bytes (`0x20`, `0x09`, `0x0A`, `0x0D`) in `[buf, buf + len)` and return the 0-based byte offset of the first non-whitespace byte, or `len` if all bytes are whitespace.

- Pure, bounded loop (`<= len` iterations), 1 linear memory page, zero side effects.
