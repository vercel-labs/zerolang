# bmp-arm64/tiff_endian_kind@0.0.0

Classify TIFF 6.0 byte-order and magic header.

Returns `1` for little-endian TIFF (`II*\0`), `2` for big-endian TIFF (`MM\0*`) when `len >= 8`, else `0`.
