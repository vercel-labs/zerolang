# Convention (AArch64)

`x0 = dst`, `x1 = buf_cap` (`0..4096`), `x2 = src`, `x3 = src_len` (`0..4096`), returns `x0 = decoded_len` or `-1`. Zero stack bytes.
