# codec/b32_encode_block5@0.0.0

## x86_64

Encode a 5-byte binary block `src[0..5)` into 8 RFC 4648 §6 Base32 ASCII characters (`'A'..'Z'`, `'2'..'7'`) in disjoint writable `dst[0..8)` without lookup tables, returning `8`.

- ABI: `rdi = dst` (write, 8 bytes), `rsi = src` (read, 5 bytes) -> `rax = 8`.

## arm64

Encode a 5-byte binary block `src[0..5)` into 8 RFC 4648 §6 Base32 ASCII characters in `dst[0..8)`.

- ABI: `x0 = dst` (write, 8 bytes), `x1 = src` (read, 5 bytes) -> `x0 = 8`.

## wasm32

Encode a 5-byte binary block `src[0..5)` into 8 RFC 4648 §6 Base32 ASCII characters in `dst[0..8)`.

- ABI: `(dst: i32, src: i32) -> written: i32` (`8`).
