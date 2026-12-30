# font/parquet_has_magic@0.0.0

Detect Apache Parquet file header magic.

Checks whether `buf[0..len)` is at least 12 bytes and begins with ASCII `PAR1` (`50 41 52 31`).

## wasm32

Return `1` if `len >= 12` and `buf[0..4] == "PAR1"`, else `0`.

- ABI: `(buf: i32, len: i32) -> result: i32`.
