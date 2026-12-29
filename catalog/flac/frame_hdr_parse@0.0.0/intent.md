# flac/frame_hdr_parse@0.0.0

Parse and verify an RFC 9639 FLAC frame header from `buf[0..len)`, including UTF-8-coded frame/sample number validation, extended block-size/sample-rate sizing, and CRC-8 (polynomial `0x07`) verification.

- Validates 14-bit sync `0xfff8`/`0xfff9`, non-reserved block-size (`1..15`), sample-rate (`0..14`), channel-assignment (`0..10`), sample-size (`0..6` excluding `3`), reserved zero bit, valid 1..7-byte UTF-8 coded number, and matching CRC-8 byte.
- Writes 24-byte LE struct `{ u32 blocking, u32 bs_code, u32 sr_code, u32 ch_assign, u32 ss_code, u32 hdr_bytes }` to `out` only on success and returns `hdr_bytes` (`6..16`), or `-1` on any error.
