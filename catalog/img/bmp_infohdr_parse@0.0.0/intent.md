# bmp_infohdr_parse@0.0.0

Validate a 54-byte Windows BMP header (`BITMAPFILEHEADER` + `BITMAPINFOHEADER`) at `[buf, buf + len)` (`len >= 54`): `"BM"` magic, `bfOffBits >= 54`, `biSize >= 40`, `biPlanes == 1`, `biCompression == 0` (`BI_RGB`), `biBitCount` in `{24, 32}`, `1 <= width <= 65535`, and `1 <= |height| <= 65535` (supports both bottom-up `height > 0` and top-down `height < 0`). Returns packed `(top_down << 40) | (bpp << 32) | (abs_height << 16) | width`, or `-1` on invalid or truncated headers.
