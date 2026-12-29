# qoi_header_parse@0.0.0

Validate a 14-byte QOI image header at `[buf, buf + len)` (`len >= 14`): magic `"qoif"`, big-endian `1 <= width, height <= 65535`, `channels` in `{3, 4}`, and `colorspace` in `{0, 1}`. Returns packed `(colorspace << 40) | (channels << 32) | (height << 16) | width`, or `-1` on invalid or truncated headers.
