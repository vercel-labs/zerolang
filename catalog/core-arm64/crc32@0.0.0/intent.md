# core-arm64/crc32@0.0.0

## Behavior

Computes the IEEE 802.3 CRC-32 checksum (reversed polynomial `0xedb88320`) over `buf[0 .. len-1]` (`x0`, `x1`) starting from `seed` (`w2`), returning the 32-bit checksum zero-extended in `x0`.

## ABI and resource limits

- ABI (`zerolang-leaf-arm64-v1`): `x0 = buf`, `x1 = len`, `w2 = seed` -> `x0 = crc` (`0..0xffffffff`).
- Clobbers `x0..x7` and `flags`, preserves `x8..x30` and `sp` per `contract.json`.
- Code size: 92 bytes (<= 256-byte `zerolang-leaf-arm64-v1` limit).
- Stack depth: 0 bytes.
- Parity counterpart of `core/crc32@0.0.0`.
