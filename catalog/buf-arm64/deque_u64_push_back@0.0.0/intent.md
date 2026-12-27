# buf-arm64/deque_u64_push_back@0.0.0

Appends one `u64` at the tail of caller-owned circular storage `data[0..cap)` (`cap <= 512`) using `deque_hdr_v1`; returns `0`, `-11` (`-EAGAIN`) if full, or `-22` (`-EINVAL`) on invalid header.

- Straight-line, 0 stack bytes, 0 callee-saved registers modified, zero in-memory pointers.
