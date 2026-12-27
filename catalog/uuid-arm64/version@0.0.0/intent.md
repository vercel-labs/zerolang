# uuid-arm64/version@0.0.0

Extracts the 4-bit RFC 9562 version field (`0..15`) from the high nibble of byte 6 of a 16-byte UUID buffer.

- Pure, straight-line, zero stack bytes, zero callee-saved registers modified.
- Accepts arbitrary 1-byte alignment in any readable memory region.
