# tga_header_parse@0.0.0

Validate an 18-byte TGA image header at `[buf, buf + len)` (`len >= 18`): `color_map_type == 0`, `image_type` in `{2, 10}` (24/32-bit truecolor) or `{3, 11}` (8-bit grayscale), and little-endian `1 <= width, height <= 65535`. Returns packed `(top_origin << 48) | (pixel_depth << 40) | (image_type << 32) | (height << 16) | width`, where `top_origin = (descriptor >> 5) & 1`, or `-1` on invalid or truncated headers.
