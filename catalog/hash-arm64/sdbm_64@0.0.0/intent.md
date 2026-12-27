# hash-arm64/sdbm_64@0.0.0

Computes the 64-bit SDBM byte hash `h = b + (h << 6) + (h << 16) - h` (mod `2^64`) over `buf[0..len)` (`len <= 4096`).

- Pure leaf, 0 stack bytes, 0 callee-saved registers modified.
