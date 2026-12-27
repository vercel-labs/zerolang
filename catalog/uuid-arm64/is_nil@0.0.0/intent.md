# uuid-arm64/is_nil@0.0.0

Tests whether all 16 bytes of a UUID buffer are zero (RFC 9562 Section 5.9 Nil UUID), returning `1` when nil and `0` otherwise.

- Pure, straight-line, zero stack bytes, zero callee-saved registers modified.
- Accepts arbitrary 1-byte alignment in any readable memory region.
