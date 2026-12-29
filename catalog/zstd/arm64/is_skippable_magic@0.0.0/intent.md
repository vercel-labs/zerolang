# zstd-arm64/is_skippable_magic@0.0.0

Detect RFC 8878 Zstandard skippable frame magic.

Checks whether `buf[0..len)` is at least 8 bytes and `buf[0..4]` lies in the RFC 8878 §3.1.2 skippable range `0x184d2a50..0x184d2a5f`.
