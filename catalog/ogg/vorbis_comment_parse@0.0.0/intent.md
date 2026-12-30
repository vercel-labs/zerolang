# ogg/vorbis_comment_parse@0.0.0

Parse and validate a Vorbis/Opus/FLAC comment header block from `buf[0..len)` (`len <= 4096`) into 5 little-endian `u32` fields in `out[0..20)`: `{ vendor_off, vendor_len, comment_count, comments_off, total_bytes }`.

- Validates `8 <= len <= 4096`, `vendor_len <= len - 8`, `comment_count <= 256`, and every comment string's 32-bit length stays within `len` without overflow.
- Returns `total_bytes` consumed on success, or `-1` on malformed/truncated input (failing closed without modifying `out`).
