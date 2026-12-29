# Convention (AArch64)

`x0 = src`, `x1 = src_len`, `x2 = pos`, `x3 = base` (`0..15`), returns `x0 = (consumed << 32) | total_len` or `-1`. Zero stack bytes.
