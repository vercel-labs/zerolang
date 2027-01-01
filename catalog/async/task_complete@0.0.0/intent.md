# async/task_complete@0.0.0

Guarded task state transition from `RUNNING (2)` to `next_state` in `{WAITING (3), DONE (4), CANCELLED (5)}`.

- Updates `states[idx] = next_state` and returns `1` iff `idx < n`, `states[idx] == 2`, and `3 <= next_state <= 5`.
- Otherwise returns `0` leaving all memory unchanged.
