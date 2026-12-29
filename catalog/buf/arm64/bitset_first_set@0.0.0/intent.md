# buf-arm64/bitset_first_set

Return the 0-based LSB-first bit index of the first `1` bit in byte-addressed bitset `[buf, buf + len)`, or `-1` if all bits are zero.

- ABI: `x0 = buf`, `x1 = len` -> `x0 = bit_index (-1 | 0..len*8-1)`.
