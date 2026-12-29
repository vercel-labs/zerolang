# core/crc32@0.0.0

Computes the IEEE 802.3 CRC-32 checksum (reversed polynomial `0xedb88320`) over `buf[0 .. len-1]` starting from `seed`.

## Behavior

- Pass `seed = 0` for a fresh checksum, or pass a previous CRC-32 result to stream across chunks.
- On `len == 0`, returns `seed` zero-extended to 64 bits without reading `buf`.
- Uses a branchless 8-iteration bitwise inner loop so no lookup table or `rodata.bin` is required.
