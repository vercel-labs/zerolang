# webp_vp8x_parse@0.0.0

Validate a 30-byte Extended WebP (`RIFF` + `WEBP` + `VP8X` chunk of length `10`) header at `[buf, buf + len)` (`len >= 30`, `align: 4`): reserved flag bits (`0xc1`) and reserved bytes `[21..23]` clear, and 24-bit canvas dimensions `1 <= width, height <= 65535`. Returns packed `(flags << 32) | (height << 16) | width`, or `-1` on invalid or truncated headers.
