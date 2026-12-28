# bmp-arm64/qoi_has_magic@0.0.0

Detect QOI v1.0 14-byte image header magic.

Checks whether `buf[0..len)` is at least 14 bytes and begins with ASCII `qoif` (`71 6f 69 66`).
