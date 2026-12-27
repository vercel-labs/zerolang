# ulid-arm64/timestamp_ms@0.0.0

Extracts the 48-bit big-endian Unix epoch millisecond timestamp from bytes `0..5` of a 16-byte ULID buffer.

- Zero stack bytes, zero callee-saved registers modified, arbitrary 1-byte alignment.
