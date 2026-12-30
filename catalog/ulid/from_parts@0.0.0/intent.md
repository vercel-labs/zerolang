# ulid/from_parts@0.0.0

Constructs a complete 16-byte big-endian ULID in `dst[0..16)` from a 48-bit Unix epoch millisecond timestamp `ts_ms` (`dst[0..5]`), 16-bit upper randomness `hi16` (`dst[6..7]`), and 64-bit lower randomness `lo64` (`dst[8..15]`), returning `0`.

- Zero stack bytes, zero callee-saved registers modified, arbitrary 1-byte alignment.
