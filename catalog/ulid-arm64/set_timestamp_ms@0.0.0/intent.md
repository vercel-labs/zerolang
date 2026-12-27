# ulid-arm64/set_timestamp_ms@0.0.0

Writes the low 48 bits of a Unix epoch millisecond timestamp into bytes `0..5` (big-endian) of a 16-byte ULID buffer, preserving the 80-bit randomness bytes `6..15`.

- Zero stack bytes, zero callee-saved registers modified, arbitrary 1-byte alignment.
