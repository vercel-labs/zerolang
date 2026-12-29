# bmp-arm64/has_magic@0.0.0

Detect Windows BMP BITMAPFILEHEADER magic.

Checks whether `buf[0..len)` is at least 14 bytes and begins with ASCII `BM` (`42 4d`).
