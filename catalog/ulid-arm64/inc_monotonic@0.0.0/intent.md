# ulid-arm64/inc_monotonic@0.0.0

Monotonically increments the 80-bit big-endian randomness component (`buf[6..15]`) of a 16-byte ULID in-place, preserving `buf[0..5]` and returning `1` on 80-bit overflow without modifying the buffer.

- Zero stack bytes, zero callee-saved registers modified, arbitrary 1-byte alignment.
