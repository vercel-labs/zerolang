# uuid-arm64/cmp@0.0.0

Compares two 16-byte RFC 9562 UUID buffers in unsigned big-endian byte order (preserving UUIDv7 chronological order), returning `-1`, `0`, or `1`.

- Zero stack bytes, zero callee-saved registers modified, arbitrary 1-byte alignment.
