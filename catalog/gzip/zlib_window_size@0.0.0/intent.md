# gzip/zlib_window_size@0.0.0

Compute the RFC 1950 §2.2 ZLIB LZ77 sliding window size in bytes (`1 << ((cmf >> 4) + 8)`, `256..32768`) for a valid DEFLATE CMF byte (`CM == 8` and `CINFO <= 7`), or `0` if invalid.

- Straight-line, zero stack bytes, zero callee-saved registers modified.
