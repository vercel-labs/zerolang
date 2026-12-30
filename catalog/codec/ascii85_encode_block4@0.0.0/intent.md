# codec/ascii85_encode_block4@0.0.0

## x86_64

Encode a 4-byte big-endian binary block `src[0..4)` into 5 Adobe/RFC 1924 Ascii85 (Base85) ASCII characters (`'!'..'u'`, `33..117`) in disjoint writable `dst[0..5)` without lookup tables, returning `5`.

- ABI: `rdi = dst` (write, 5 bytes), `rsi = src` (read, 4 bytes) -> `rax = 5`.

## arm64

Encode a 4-byte big-endian binary block `src[0..4)` into 5 Ascii85 ASCII characters (`'!'..'u'`) in `dst[0..5)`.

- ABI: `x0 = dst` (write, 5 bytes), `x1 = src` (read, 4 bytes) -> `x0 = 5`.

## wasm32

Encode a 4-byte big-endian binary block `src[0..4)` into 5 Ascii85 ASCII characters (`'!'..'u'`) in `dst[0..5)`.

- ABI: `(dst: i32, src: i32) -> written: i32` (`5`).
