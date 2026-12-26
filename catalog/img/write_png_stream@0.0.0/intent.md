# img/write_png_stream@0.0.0

Zero-`.bss` streaming RFC 2083 lossless RGB8 PNG encoder using RFC 1951 stored DEFLATE blocks (one block per scanline). Emits header (`mode=0`, 43 bytes), individual RGB8 rows (`mode=1`, `6 + 3*width` bytes each), and trailer (`mode=2`, 20 bytes) while maintaining running IDAT CRC-32 and zlib Adler-32 in a 32-byte caller-owned state struct.
