# hash-arm64/fnv1_64@0.0.0

Computes the 64-bit FNV-1 hash (multiply by `0x100000001b3` then XOR byte, offset basis `0xcbf29ce484222325`) over `buf[0..len)` (`len <= 4096`).

- Pure leaf, 0 stack bytes, 0 callee-saved registers modified.
