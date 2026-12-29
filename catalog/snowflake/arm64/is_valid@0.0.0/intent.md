# snowflake-arm64/is_valid@0.0.0

Tests whether a 64-bit value has the canonical Snowflake sign bit cleared (`(id >> 63) == 0`), returning `1` if valid and `0` otherwise.

- Zero stack bytes, zero callee-saved registers modified, pure straight-line bit operations.
