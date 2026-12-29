# arch-arm64/rar5_has_magic@0.0.0

Detect RAR 5.0 8-byte archive signature.

Checks whether `buf[0..len)` is at least 8 bytes and begins with `52 61 72 21 1a 07 01 00` (`Rar!\x1a\x07\x01\x00`).
