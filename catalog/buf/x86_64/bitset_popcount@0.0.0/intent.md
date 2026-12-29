# buf/bitset_popcount

Count the total number of set (`1`) bits across byte-addressed bitset `[buf, buf + len)` using a branchless SWAR byte popcount loop.

- ABI: `rdi = buf`, `rsi = len` -> `rax = bit_count` (`0..len*8`).
