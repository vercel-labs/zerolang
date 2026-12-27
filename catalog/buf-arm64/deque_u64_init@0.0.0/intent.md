# buf-arm64/deque_u64_init@0.0.0

Initializes an index-only 24-byte `deque_hdr_v1` (`head=0`, `len=0`, `cap=cap`) for `1 <= cap <= 512`, returning `0` or zeroing all fields and returning `-22` (`-EINVAL`) otherwise.

- Straight-line, 0 stack bytes, 0 callee-saved registers modified, zero in-memory pointers.
