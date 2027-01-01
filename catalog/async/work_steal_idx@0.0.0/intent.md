# async/work_steal_idx@0.0.0

Chase-Lev work-stealing deque pop/steal operation.

- `ring`: read-only `u32[cap]` ring buffer (`4096`-byte workspace, `cap_mask = cap - 1 <= 1023`).
- `hdr`: `u64[2]` `{ top, bottom }` header (`16` bytes).
- If `top >= bottom` (empty), returns `0xffffffff` leaving memory unchanged.
- If `steal_from_top != 0` (thief steals oldest FIFO), returns `ring[top & cap_mask]` and increments `hdr[0] = top + 1`.
- Else (owner pops newest LIFO), decrements `hdr[1] = bottom - 1` and returns `ring[(bottom - 1) & cap_mask]`.
