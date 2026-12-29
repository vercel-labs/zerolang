# lz4_frame_hdr_parse@0.0.0

Validate an LZ4 Frame Format header prefix at `[src, src + len)` (`len >= 7`): 4-byte magic `04 22 4d 18`, FLG version `01` and reserved bit 1 clear, and BD reserved bits clear with block-max-size ID in `4..7`. Does not validate the header XXH32 checksum. Returns packed `(BD << 8) | FLG` (`0..65535`), or `-1` on invalid or truncated input.
