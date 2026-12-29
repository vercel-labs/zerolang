# crypto-arm64/sha256_small_sigma0@0.0.0

Computes the FIPS 180-4 §4.1.2 SHA-256 message-schedule function `σ0(x) = ROTR(x, 7) ^ ROTR(x, 18) ^ (x >>> 3)` on a 32-bit word `x`, zero-extended to 64 bits.

- Straight-line, constant-time, 0 branches, 0 stack bytes, 0 callee-saved registers modified.
