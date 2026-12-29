# snowflake-arm64/next_seq@0.0.0

Advances a valid 64-bit Snowflake ID's 12-bit sequence field by 1 within the same millisecond (`id + 1`), returning `0xffffffffffffffff` (`-1`) if the sign bit is set or the sequence is already `4095`.

- Zero stack bytes, zero callee-saved registers modified, pure straight-line bit operations.
