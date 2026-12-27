# hash-arm64/xxh64_avalanche@0.0.0

Applies the canonical xxHash64 final 64-bit avalanche mix (`h ^= h>>33; h *= PRIME64_2; h ^= h>>29; h *= PRIME64_3; h ^= h>>32`).

- 0 stack bytes, 0 callee-saved registers modified.
