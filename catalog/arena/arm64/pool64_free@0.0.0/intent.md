# arena-arm64/pool64_free@0.0.0

Frees slot `idx` in an index-only 24-byte `pool_hdr_v1` with double-free detection; returns `0` on success or `-22` (`-EINVAL`) on out-of-range index, corrupt header, or double-free.

- 0 stack bytes, 0 callee-saved registers modified, zero in-memory pointers.
