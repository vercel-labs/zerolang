# gzip/zlib_header_valid@0.0.0

Validate a 2-byte RFC 1950 §2.2 ZLIB stream header at `buf[0..len)`:

- Requires `len >= 2`, `CM == 8` (DEFLATE), `CINFO <= 7` (window <= 32 KiB), and `((CMF << 8) | FLG) % 31 == 0` (FCHECK).
- Uses division-free Mersenne-31 folding (`2^5 ≡ 1 mod 31`).
- Straight-line, zero stack bytes, zero callee-saved registers modified, arbitrary 1-byte alignment.
