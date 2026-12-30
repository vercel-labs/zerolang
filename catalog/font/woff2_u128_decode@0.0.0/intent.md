# font/woff2_u128_decode

Decode a WOFF2 `UIntBase128` variable-length unsigned 32-bit integer from `(buf, len)`
per W3C WOFF2 §2.5.1. Rejects empty input, non-minimal leading `0x80` byte, >5 bytes,
truncated sequences, and 32-bit overflow (`(accum & 0xfe000000) != 0`). Stores the
decoded `u32` at `out` and returns bytes consumed (`1..5`), or `-1` without modifying `out`.
