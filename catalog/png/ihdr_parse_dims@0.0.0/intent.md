# ihdr_parse_dims@0.0.0

Validate the RFC 2083 PNG signature and IHDR header fields (chunk length `13`, type `"IHDR"`, `1 <= width, height <= 65535`, 8/16-bit depth/color-type rules, compression `0`, filter `0`, interlace `0..1`) in a `>= 33`-byte 4-byte-aligned prefix at `[buf, buf + len)` (does not check the trailing 4-byte IHDR CRC-32; pair with `hash/crc32_ieee`). Returns packed `(color_type << 40) | (bit_depth << 32) | (height << 16) | width`, or `-1` on invalid headers.
