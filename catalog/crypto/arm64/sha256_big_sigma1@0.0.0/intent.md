# crypto-arm64/sha256_big_sigma1@0.0.0

Computes the FIPS 180-4 §4.1.2 SHA-256 compression function `Σ1(x) = ROTR(x, 6) ^ ROTR(x, 11) ^ ROTR(x, 25)` on a 32-bit word `x`, zero-extended to 64 bits.

- Straight-line, constant-time, 0 branches, 0 stack bytes, 0 callee-saved registers modified.
