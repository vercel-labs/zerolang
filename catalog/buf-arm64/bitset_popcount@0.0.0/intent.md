# buf-arm64/bitset_popcount

Count the total number of set (`1`) bits across byte-addressed bitset `[buf, buf + len)` using a branchless SWAR byte popcount loop.

- ABI: `x0 = buf`, `x1 = len` -> `x0 = bit_count` (`0..len*8`).
