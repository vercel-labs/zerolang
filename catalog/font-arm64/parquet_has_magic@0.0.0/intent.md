# font-arm64/parquet_has_magic@0.0.0

Detect Apache Parquet file header magic.

Checks whether `buf[0..len)` is at least 12 bytes and begins with ASCII `PAR1` (`50 41 52 31`).
