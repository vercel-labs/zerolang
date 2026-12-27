# arena-arm64/pool64_is_live@0.0.0

Returns `1` if slot `idx` in `pool_hdr_v1` is currently allocated (`free_mask` bit is 0), `0` if free, or `-22` (`-EINVAL`) if `cap` or `idx` is out of range.

- 0 stack bytes, 0 callee-saved registers modified, zero in-memory pointers.
