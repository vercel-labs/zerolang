# img/write_png_stored@0.0.0

Encodes a packed 24-bit RGB image (`rgb8`) into a standalone RFC 2083 lossless PNG in `out_buf` using RFC 1951 stored DEFLATE blocks.

## Behavior

- Writes PNG signature, `IHDR` (8-bit RGB, filter 0, non-interlaced), `IDAT` (zlib wrapper with one stored DEFLATE block per scanline plus big-endian Adler-32), and `IEND`.
- Each scanline has length `1 + 3 * width <= 49153 <= 65535`, so every image up to `16384 x 16384` encodes deterministically with zero external calls and zero dynamic allocation.
- Exact output length is `63 + height * (6 + 3 * width)` bytes, returned in `rax`.
