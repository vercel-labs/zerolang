# font/woff_has_magic@0.0.0

Detect W3C WOFF 1.0 font container magic.

Checks whether `buf[0..len)` is at least 44 bytes (WOFF 1.0 header size) and begins with ASCII `wOFF` (`77 4f 46 46`).

## wasm32

Return `1` if `len >= 44` and `buf[0..4] == "wOFF"`, else `0`.

- ABI: `(buf: i32, len: i32) -> result: i32`.
