# gzip-arm64/lz4_has_magic@0.0.0

Detect LZ4 Frame Format 4-byte magic prefix.

Checks whether `buf[0..len)` is at least 7 bytes and begins with the LZ4 Frame Format v1.6.4 magic `04 22 4d 18` (`0x184d2204` little-endian).
