# buf-arm64/u64_max

Return the maximum unsigned 64-bit integer across `[arr, arr + count*8)`, or `0` when `count == 0`.

- ABI: `x0 = arr` (8-byte aligned), `x1 = count` -> `x0 = max_val`.
