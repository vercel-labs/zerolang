# ulid-arm64/is_max@0.0.0

Tests whether all 16 bytes of a ULID buffer are `0xff` (`7ZZZZZZZZZZZZZZZZZZZZZZZZZ`), returning `1` or `0`.

- Zero stack bytes, zero callee-saved registers modified, arbitrary 1-byte alignment.
