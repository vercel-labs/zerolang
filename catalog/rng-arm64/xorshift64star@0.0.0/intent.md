# rng-arm64/xorshift64star@0.0.0

Advances an 8-byte aligned 64-bit `xorshift64*` PRNG state in place (`x ^= x >> 12; x ^= x << 25; x ^= x >> 27`) and returns `x * 0x2545f4914f6cdd1d` mod `2^64`.

- 0 stack bytes, 0 callee-saved registers modified.
