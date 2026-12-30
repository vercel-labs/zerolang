# sqlite/varint_decode_u64@0.0.0

## x86_64

Decode an SQLite 3 §2.1 big-endian 1..9-byte Huffman varint at `[buf, buf + len)` into an unsigned 64-bit integer. Bytes `0..7` contribute 7 payload bits with bit 7 as continuation flag; byte `8` contributes all 8 bits unconditionally. Returns `0` if the buffer is empty or truncated (pair with `sqlite/varint_len` to validate length and advance cursor).

- ABI: `rdi = buf` (readable, span `rsi`), `rsi = len` -> `rax = val` (`u64`).

## arm64

Same SQLite 3 big-endian 64-bit varint decoder.

- ABI: `x0 = buf` (readable, span `x1`), `x1 = len` -> `x0 = val` (`u64`).

## wasm32

Same SQLite 3 big-endian 64-bit varint decoder.

- ABI: `export "varint_decode_u64" (buf: i32, len: i32) -> i64`.
