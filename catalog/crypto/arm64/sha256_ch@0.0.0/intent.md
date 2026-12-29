# crypto-arm64/sha256_ch@0.0.0

Computes the FIPS 180-4 §4.1.2 SHA-256 choose function `Ch(e, f, g) = (e & f) ^ (~e & g)` on three 32-bit words, zero-extended to 64 bits.

- Straight-line, constant-time, 0 branches, 0 stack bytes, 0 callee-saved registers modified.
