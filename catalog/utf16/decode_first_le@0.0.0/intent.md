# utf16/decode_first_le@0.0.0

## x86_64

Decode the first Unicode scalar from UTF-16LE bytes in `buf[0..len-1]`. Returns packed `(bytes_consumed << 24) | cp` (`bytes_consumed` = `2` or `4`), or `-1` on empty, truncated, or unpaired surrogate input.

- ABI: `rdi = buf` (readable, span `rsi`), `rsi = len` -> `rax = packed` (`-1 | 0x02000000..0x0410ffff`).

## arm64

- ABI: `x0 = buf`, `x1 = len` -> `x0 = packed`.

## wasm32

- ABI: `(buf: i32, len: i32) -> packed: i32`.
