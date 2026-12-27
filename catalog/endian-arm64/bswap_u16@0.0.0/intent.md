# endian-arm64/bswap_u16@0.0.0

Reverses the byte order of the low 16 bits of `x` (`((x & 0xff) << 8) | ((x >> 8) & 0xff)`), zero-extended to 64 bits.

- Straight-line, branchless, 0 stack bytes, 0 callee-saved registers modified.
