# snowflake-arm64/node_id@0.0.0

Extracts the 10-bit node/machine identifier (`(id >> 12) & 0x3ff`, `0..1023`) from a 64-bit Snowflake ID.

- Zero stack bytes, zero callee-saved registers modified, pure straight-line bit operations.
