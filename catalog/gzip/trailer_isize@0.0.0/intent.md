# gzip/trailer_isize@0.0.0

Extract the 32-bit little-endian ISIZE field (`buf[len - 4 .. len)`, uncompressed length modulo 2^32) from the 8-byte RFC 1952 §2.3.1 GZIP member trailer when `len >= 18`, or `0` if `len < 18`.

- Straight-line, zero stack bytes, zero callee-saved registers modified, arbitrary 1-byte alignment.
