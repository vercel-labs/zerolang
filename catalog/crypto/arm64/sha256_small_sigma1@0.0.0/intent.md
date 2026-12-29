# crypto-arm64/sha256_small_sigma1@0.0.0

Computes the FIPS 180-4 §4.1.2 SHA-256 message-schedule function `σ1(x) = ROTR(x, 17) ^ ROTR(x, 19) ^ (x >>> 10)` on a 32-bit word `x`, zero-extended to 64 bits.

- Straight-line, constant-time, 0 branches, 0 stack bytes, 0 callee-saved registers modified.
