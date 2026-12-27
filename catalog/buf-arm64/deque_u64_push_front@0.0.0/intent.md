# buf-arm64/deque_u64_push_front@0.0.0

Prepends one `u64` at the head of caller-owned circular storage `data[0..cap)` (`cap <= 512`), wrapping `head = 0 -> cap - 1`; returns `0`, `-11` (`-EAGAIN`) if full, or `-22` (`-EINVAL`).

- Straight-line, 0 stack bytes, 0 callee-saved registers modified, zero in-memory pointers.
