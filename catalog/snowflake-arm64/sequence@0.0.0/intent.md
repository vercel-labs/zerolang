# snowflake-arm64/sequence@0.0.0

Extracts the 12-bit per-millisecond sequence number (`id & 0xfff`, `0..4095`) from a 64-bit Snowflake ID.

- Zero stack bytes, zero callee-saved registers modified, pure straight-line bit operations.
