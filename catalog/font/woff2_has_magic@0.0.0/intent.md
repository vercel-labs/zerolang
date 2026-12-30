# font/woff2_has_magic@0.0.0

Detect W3C WOFF2 font container magic.

Checks whether `buf[0..len)` is at least 48 bytes (WOFF2 header size) and begins with ASCII `wOF2` (`77 4f 46 32`).

## wasm32

Return `1` if `len >= 48` and `buf[0..4] == "wOF2"`, else `0`.

- ABI: `(buf: i32, len: i32) -> result: i32`.
