# buf/u64_max

Return the maximum unsigned 64-bit integer across `[arr, arr + count*8)`, or `0` when `count == 0`.

- ABI: `rdi = arr` (8-byte aligned), `rsi = count` -> `rax = max_val`.
