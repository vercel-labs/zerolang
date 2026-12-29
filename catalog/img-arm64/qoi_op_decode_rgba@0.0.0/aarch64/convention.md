# Convention (AArch64)

`x0 = src`, `x1 = src_len`, `x2 = index` (256 B), `x3 = prev_rgba`, returns `x0 = (run << 40) | (consumed << 32) | rgba_u32` or `UINT64_MAX`. Zero stack bytes.
