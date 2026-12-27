# uuid-arm64/eq@0.0.0

Compares two 16-byte RFC 9562 UUID buffers for equality, returning `1` when all 16 bytes match and `0` otherwise.

- Zero stack bytes, zero callee-saved registers modified, arbitrary 1-byte alignment.
