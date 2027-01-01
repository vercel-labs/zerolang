# async/work_steal_push@0.0.0

Chase-Lev work-stealing deque owner push.

- `ring`: `u32[cap]` power-of-2 ring buffer (`4096`-byte workspace, `cap_mask = cap - 1 <= 1023`).
- `hdr`: `u64[2]` `{ top, bottom }` header (`16` bytes).
- If `(bottom - top) <= cap_mask`, stores `ring[bottom & cap_mask] = task_id`, increments `hdr[1] = bottom + 1`, and returns `1`; else returns `0` leaving memory unchanged.
