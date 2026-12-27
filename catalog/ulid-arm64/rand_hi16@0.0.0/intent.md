# ulid-arm64/rand_hi16@0.0.0

Extracts the upper 16 bits (bytes `6..7`, big-endian) of the 80-bit randomness component of a 16-byte ULID.

- Zero stack bytes, zero callee-saved registers modified, arbitrary 1-byte alignment.
