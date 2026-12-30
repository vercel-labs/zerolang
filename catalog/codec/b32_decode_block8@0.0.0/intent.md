# codec/b32_decode_block8@0.0.0

## x86_64

Decode 8 strict RFC 4648 §6 Base32 ASCII characters (`'A'..'Z'`, `'2'..'7'`) from `src[0..8)` into 5 binary bytes in disjoint writable `dst[0..5)`, returning `5` on success or `-22` (`-EINVAL`) on any invalid character (leaving `dst` untouched on error). Exact inverse of `codec/b32_encode_block5`.

- ABI: `rdi = dst` (write, 5 bytes), `rsi = src` (read, 8 bytes) -> `rax = 5 | -22`.

## arm64

Decode 8 strict RFC 4648 §6 Base32 ASCII characters from `src[0..8)` into 5 binary bytes in `dst[0..5)`.

- ABI: `x0 = dst` (write, 5 bytes), `x1 = src` (read, 8 bytes) -> `x0 = 5 | -22`.

## wasm32

Decode 8 strict RFC 4648 §6 Base32 ASCII characters from `src[0..8)` into 5 binary bytes in `dst[0..5)`.

- ABI: `(dst: i32, src: i32) -> decoded_or_err: i32` (`5 | -22`).
