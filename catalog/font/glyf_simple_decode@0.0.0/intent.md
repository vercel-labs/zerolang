# font/glyf_simple_decode

Decode a simple TrueType `glyf` outline (`1 <= numberOfContours <= 64`) from `(buf, len)`
into `out_pts[0..numPts]` (`numPts <= min(256, out_cap)`), where each 8-byte output record
stores `[x: i16 LE, y: i16 LE, flags: u8, 0, 0, 0]`.
Skips `endPtsOfContours` and hinting instructions, expands RLE flags (`REPEAT_FLAG = 0x08`),
and decodes delta-encoded X and Y coordinates (8-bit positive/negative short vectors,
repeat-same zero deltas, and 16-bit big-endian signed deltas).
Returns `numPts` (`1..256`), or `-1` on compound glyphs, truncation, or overflow.
