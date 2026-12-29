# snowflake-arm64/pack@0.0.0

Packs a 41-bit timestamp offset `ts_ms`, 10-bit `node_id` (`0..1023`), and 12-bit `seq` (`0..4095`) into a 64-bit Snowflake ID with sign bit 0: `((ts_ms & 0x1ffffffffff) << 22) | (node_id << 12) | seq`.

- Zero stack bytes, zero callee-saved registers modified, pure straight-line bit operations.
