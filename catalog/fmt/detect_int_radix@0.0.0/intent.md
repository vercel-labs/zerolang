# fmt/detect_int_radix@0.0.0

## x86_64

Detect integer literal base prefix in `buf[0..len-1]`: returns packed `(radix << 8) | prefix_len`, or `0` when `len == 0`.
- `"0x"`/`"0X"` -> `0x1002` (radix 16, prefix 2)
- `"0b"`/`"0B"` -> `0x0202` (radix 2, prefix 2)
- `"0o"`/`"0O"` -> `0x0802` (radix 8, prefix 2)
- `"0"` followed by `'0'..'7'` -> `0x0801` (radix 8, prefix 1)
- Any other non-empty input -> `0x0a00` (radix 10, prefix 0)

- ABI: `rdi = buf` (readable, span `rsi`), `rsi = len` -> `rax = packed` (`0..4098`).

## arm64

Detect integer literal base prefix in `buf[0..len-1]`: returns packed `(radix << 8) | prefix_len`, or `0` when `len == 0`.

- ABI: `x0 = buf` (readable, span `x1`), `x1 = len` -> `x0 = packed` (`0..4098`).

## wasm32

Detect integer literal base prefix in linear memory `buf[0..len-1]`: returns packed `(radix << 8) | prefix_len`, or `0` when `len == 0`.

- ABI: `(buf: i32, len: i32) -> packed: i32` (`0..4098`).
