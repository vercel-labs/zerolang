# arena-arm64/pool64_alloc@0.0.0

Allocates the lowest-index free slot (`0..63`) from an index-only 24-byte `pool_hdr_v1`, updating `used` and `free_mask`; returns slot index (`0..63`), `-11` (`-EAGAIN`) if exhausted, or `-22` (`-EINVAL`) on corrupt header.

- 0 stack bytes, 0 callee-saved registers modified, zero in-memory pointers.
