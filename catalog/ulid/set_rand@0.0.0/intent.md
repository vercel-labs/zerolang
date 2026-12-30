# ulid/set_rand@0.0.0

Writes the 80-bit randomness component (`hi16` in bytes `6..7` and `lo64` in bytes `8..15`, big-endian) into a 16-byte ULID buffer while preserving the 48-bit timestamp bytes `0..5`, returning `0`.

- Zero stack bytes, zero callee-saved registers modified, arbitrary 1-byte alignment.
