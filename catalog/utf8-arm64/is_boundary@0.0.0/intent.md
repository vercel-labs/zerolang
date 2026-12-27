# utf8-arm64/is_boundary@0.0.0

Checks whether byte offset `idx` in `buf[0..len)` is a UTF-8 codepoint boundary: returns `1` if `idx == 0`, `idx == len`, or `(buf[idx] & 0xC0) != 0x80`, returns `0` on a continuation byte, and returns `-1` if `idx > len`.
