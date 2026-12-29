# buf-arm64/deque_u64_pop_front@0.0.0

Pops the head `u64` from `data[0..cap)` into `out_val` using non-colliding status codes (`0` on success, `-11` `-EAGAIN` if empty, `-22` `-EINVAL` on invalid header).

- Straight-line, 0 stack bytes, 0 callee-saved registers modified, zero in-memory pointers.
