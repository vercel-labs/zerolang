# gif_lsd_parse@0.0.0

Validate a 13-byte GIF87a/GIF89a header + Logical Screen Descriptor at `[buf, buf + len)` (`len >= 13`, `align: 4`): signature `"GIF87a"` (`is_89a=0`) or `"GIF89a"` (`is_89a=1`), little-endian `1 <= width, height <= 65535`, and packed byte 10 (`gct_flag = packed >> 7`, `gct_size = packed & 7`). Returns `(gct_flag << 40) | (gct_size << 36) | (is_89a << 32) | (height << 16) | width`, or `-1` on invalid or truncated headers.
