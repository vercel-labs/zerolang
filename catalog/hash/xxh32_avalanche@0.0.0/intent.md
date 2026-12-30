# hash/xxh32_avalanche@0.0.0

Applies the canonical xxHash32 final 32-bit avalanche mix (`h ^= h>>15; h *= 0x85ebca77; h ^= h>>13; h *= 0xc2b2ae3d; h ^= h>>16`), returning the 32-bit mixed hash zero-extended to 64 bits.

- Pure leaf, 0 stack bytes, 0 callee-saved registers modified.
