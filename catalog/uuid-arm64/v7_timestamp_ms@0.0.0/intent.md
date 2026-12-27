# uuid-arm64/v7_timestamp_ms@0.0.0

Extracts the 48-bit big-endian Unix epoch millisecond timestamp (`0..281474976710655`) from bytes `0..5` of a 16-byte RFC 9562 UUIDv7 buffer.

- Pure, straight-line, zero stack bytes, zero callee-saved registers modified.
- Accepts arbitrary 1-byte alignment in any readable memory region.
