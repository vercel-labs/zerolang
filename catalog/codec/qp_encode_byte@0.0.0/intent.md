# codec/qp_encode_byte@0.0.0

## x86_64

Encode a single byte (`0..255`) per RFC 2045 §6.7 Quoted-Printable into writable 3-byte `dst[0..3)`: writes `dst[0] = byte` and returns `1` if `byte` is a safe literal printable octet (`0x21..0x7e` excluding `'='` `0x3d`), or writes uppercase `=XX` and returns `3` otherwise (including space, tab, `'='`, control bytes, and high bytes `>= 0x7f`).

- ABI: `rdi = dst` (write, 3 bytes), `rsi = byte` (`0..255`) -> `rax = 1 | 3`.

## arm64

Encode a single byte per RFC 2045 §6.7 Quoted-Printable into `dst[0..3)` (literal -> `1`, `=XX` -> `3`).

- ABI: `x0 = dst` (write, 3 bytes), `x1 = byte` (`0..255`) -> `x0 = 1 | 3`.

## wasm32

Encode a single byte per RFC 2045 §6.7 Quoted-Printable into `dst[0..3)` (literal -> `1`, `=XX` -> `3`).

- ABI: `(dst: i32, byte: i32) -> written: i32` (`1 | 3`).
