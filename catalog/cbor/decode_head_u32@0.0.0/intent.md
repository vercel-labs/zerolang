# cbor/decode_head_u32@0.0.0

## x86_64

Decode a definite-length RFC 8949 CBOR head (`mt` in `0..6`, `ai` in `0..26`) at `buf[0..len-1]`, returning packed `(hlen << 32) | arg` (`hlen` in `{1, 2, 3, 5}`, `arg` in `0..0xffffffff`), or `-1` if empty, truncated, `mt == 7`, or `ai >= 27`.

- ABI: `rdi = buf` (readable, span `rsi`), `rsi = len` -> `rax = packed` (`-1 | 0x100000000..0x5ffffffff`).

## arm64

- ABI: `x0 = buf`, `x1 = len` -> `x0 = packed`.

## wasm32

- ABI: `(buf: i32, len: i32) -> packed: i64`.
