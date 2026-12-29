# snowflake-arm64/timestamp_ms@0.0.0

Extracts the 41-bit millisecond timestamp field (`(id >> 22) & 0x1ffffffffff`) from a 64-bit Snowflake ID.

- Zero stack bytes, zero callee-saved registers modified, pure straight-line bit operations.
