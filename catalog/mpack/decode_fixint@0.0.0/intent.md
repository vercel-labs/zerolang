# mpack/decode_fixint@0.0.0

## x86_64

Decode a single-byte MessagePack positive (`0x00..0x7f` -> `0..127`) or negative (`0xe0..0xff` -> `-32..-1`) fixint at `buf[0..len-1]`, returning `256` if empty or not a fixint.

- ABI: `rdi = buf` (readable, span `rsi`), `rsi = len` -> `rax = val` (`-32..127 | 256`).

## arm64

- ABI: `x0 = buf`, `x1 = len` -> `x0 = val`.

## wasm32

- ABI: `(buf: i32, len: i32) -> val: i32`.
