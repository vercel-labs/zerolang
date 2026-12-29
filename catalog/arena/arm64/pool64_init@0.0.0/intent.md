# arena-arm64/pool64_init@0.0.0

Initializes an index-only 24-byte `pool_hdr_v1` header (`used=0`, `cap=cap`, `free_mask=(1<<cap)-1`) for `1 <= cap <= 64`, returning `0` or zeroing the header and returning `-22` (`-EINVAL`) otherwise.

- 0 stack bytes, 0 callee-saved registers modified, zero in-memory pointers.
