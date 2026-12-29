# exr_header_magic_parse@0.0.0

Validate an 8-byte OpenEXR file header at `[buf, buf + len)` (`len >= 8`, `align: 4`): 4-byte magic `76 2f 31 01`, version `2`, reserved flag bits clear (`(byte5 & 0xe1) == 0`, `bytes 6..7 == 0`), and single-part tiled flag (`bit 9`) not combined with deep (`bit 11`) or multipart (`bit 12`). Returns feature flags `(byte5 >> 1) & 0x0f` (`0..15`), or `-1` on invalid or truncated headers.
