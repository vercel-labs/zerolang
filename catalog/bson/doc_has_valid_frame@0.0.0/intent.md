# bson/doc_has_valid_frame@0.0.0

## x86_64

Return `1` if `buf[0..len)` contains a complete BSON document frame: `len >= 5`, `5 <= doc_len <= min(len, 0x7fffffff)`, and trailing EOO byte `buf[doc_len - 1] == 0x00`, else `0`.

- ABI: `rdi = buf`, `rsi = len` (`0..65536`) -> `rax = ok` (`0 | 1`).

## arm64

- ABI: `x0 = buf`, `x1 = len` -> `x0 = ok`.

## wasm32

- ABI: `(buf: i32, len: i32) -> ok: i32`.
