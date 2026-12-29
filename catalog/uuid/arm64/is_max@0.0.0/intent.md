# uuid-arm64/is_max@0.0.0

Tests whether all 16 bytes of a UUID buffer are `0xff` (RFC 9562 Section 5.10 Max UUID), returning `1` when max and `0` otherwise.

- Pure, straight-line, zero stack bytes, zero callee-saved registers modified.
- Accepts arbitrary 1-byte alignment in any readable memory region.
