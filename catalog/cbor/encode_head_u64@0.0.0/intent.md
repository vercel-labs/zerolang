# cbor/encode_head_u64@0.0.0

## x86_64

Encode a canonical RFC 8949 §4.2.1 big-endian CBOR head for major type `mt` (`0..6`) and unsigned argument `val` (`u64`) into `dst[0..cap-1]`. Returns bytes written (`1`, `2`, `3`, `5`, or `9`), or `0` if `mt > 6` or `cap` is insufficient.

- ABI: `rdi = dst` (writable, span `rsi`), `rsi = cap`, `rdx = mt` (`0..255`), `rcx = val` (`u64`) -> `rax = written` (`0..9`).

## arm64

- ABI: `x0 = dst`, `x1 = cap`, `x2 = mt`, `x3 = val` -> `x0 = written`.

## wasm32

- ABI: `(dst: i32, cap: i32, mt: i32, val: i64) -> written: i32`.
