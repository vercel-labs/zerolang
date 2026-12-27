# crypto-arm64/sha256_big_sigma0@0.0.0

Computes the FIPS 180-4 §4.1.2 SHA-256 compression function `Σ0(x) = ROTR(x, 2) ^ ROTR(x, 13) ^ ROTR(x, 22)` on a 32-bit word `x`, zero-extended to 64 bits.

- Straight-line, constant-time, 0 branches, 0 stack bytes, 0 callee-saved registers modified.
