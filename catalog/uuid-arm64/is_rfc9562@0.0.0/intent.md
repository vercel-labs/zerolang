# uuid-arm64/is_rfc9562@0.0.0

Tests whether a 16-byte UUID buffer carries the RFC 9562 variant (`0b10` in byte 8) and a defined version (`1..8` in the high nibble of byte 6), returning `1` or `0`.

- Zero stack bytes, zero callee-saved registers modified, arbitrary 1-byte alignment.
