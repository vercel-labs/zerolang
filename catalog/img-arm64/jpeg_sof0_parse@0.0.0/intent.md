# jpeg_sof0_parse@0.0.0

Validate a baseline JPEG `SOF0` (`0xFFC0`) marker segment at `[buf, buf + len)` (`len >= 13`): marker `FF C0`, `precision == 8`, `ncomp` in `{1, 3}`, big-endian `seg_len == 8 + 3 * ncomp`, `len >= seg_len + 2`, and `1 <= width, height <= 65535`. Returns packed `(ncomp << 32) | (height << 16) | width`, or `-1` on invalid or truncated input.
