# uuid-arm64/clock_seq@0.0.0

Extracts the 14-bit RFC 9562 `clock_seq` (`((byte[8] & 0x3f) << 8) | byte[9]`, `0..16383`) from a 16-byte UUID buffer.

- Zero stack bytes, zero callee-saved registers modified, arbitrary 1-byte alignment.
