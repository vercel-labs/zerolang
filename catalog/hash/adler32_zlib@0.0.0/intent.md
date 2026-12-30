# hash/adler32_zlib@0.0.0

Computes the RFC 1950 (zlib) Adler-32 checksum `(s2 << 16) | s1` (initial `s1 = 1, s2 = 0`, modulus `65521`, branch-subtract without division) over byte span `buf[0..len)`.

- Pure leaf, 0 stack bytes, 0 callee-saved registers modified.
