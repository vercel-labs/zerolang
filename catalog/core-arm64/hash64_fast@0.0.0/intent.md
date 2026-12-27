# core-arm64/hash64_fast@0.0.0

## Behavior

Computes the MurmurHash64A-family 64-bit seeded hash (`M = 0xc6a4a7935bd1e995`, `R = 47`) over `buf[0 .. len-1]` (`x0`, `x1`) starting from `seed` (`x2`), processing 8-byte little-endian words then tail bytes and two avalanche rounds.

## ABI and resource limits

- ABI (`zerolang-leaf-arm64-v1`): `x0 = buf`, `x1 = len`, `x2 = seed` -> `x0 = hash`.
- Clobbers `x0..x7` and `flags`, preserves `x8..x30` and `sp` per `contract.json`.
- Code size: 124 bytes (<= 256-byte `zerolang-leaf-arm64-v1` limit).
- Stack depth: 0 bytes.
- Parity counterpart of `core/hash64_fast@0.0.0`.
