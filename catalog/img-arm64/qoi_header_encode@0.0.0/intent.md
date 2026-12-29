# qoi_header_encode@0.0.0

Encode a 14-byte QOI image header (`"qoif"`, big-endian `width`, `height`, `channels`, `colorspace`) into `dst[0..len)`. Requires `len >= 14`, `1 <= width, height <= 65535`, `channels` in `{3, 4}`, and `colorspace` in `{0, 1}`. Returns `14` on success, or `-1` on invalid arguments without writing `dst`.
