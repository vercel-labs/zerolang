# mem/be64_load

Decode an unaligned 64-bit big-endian unsigned integer from the first 8 bytes of `[buf, buf + len)`, returning `0` if `len < 8`.

- ABI: `rdi = buf`, `rsi = len` -> `rax = value` (`0` when `len < 8`).
