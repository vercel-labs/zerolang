# font/arrow_has_magic@0.0.0

Detect Apache Arrow IPC file format magic.

Checks whether `buf[0..len)` is at least 16 bytes and begins with ASCII `ARROW1` (`41 52 52 4f 57 31`).

## wasm32

Return `1` if `len >= 16` and `buf[0..6] == "ARROW1"`, else `0`.

- ABI: `(buf: i32, len: i32) -> result: i32`.
