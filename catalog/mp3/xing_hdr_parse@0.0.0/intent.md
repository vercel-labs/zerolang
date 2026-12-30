# mp3/xing_hdr_parse@0.0.0

Parse and validate an MP3 VBR/CBR `Xing` or `Info` header from `buf[0..len)` into 7 little-endian `u32` fields in `out[0..28)`: `{ is_info, flags, frames, bytes, has_toc, quality, consumed }`.

- Validates `"Xing"` (`is_info=0`) or `"Info"` (`is_info=1`) magic, reserved flag bits `(flags & ~0xf) == 0`, sufficient length for all present optional fields (`frames`, `bytes`, 100-byte TOC, `quality`), and `quality <= 100` when bit 3 is set.
- Returns `consumed` (`8..120`) on success, or `-1` on malformed/truncated input (failing closed without writing `out`).
