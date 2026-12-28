# zstd-arm64/has_magic@0.0.0

Detect RFC 8878 Zstandard 4-byte frame magic.

Checks whether `buf[0..len)` is at least 4 bytes and begins with the RFC 8878 §3.1.1 Zstandard magic `28 b5 2f fd` (`0xfd2fb528` little-endian).
