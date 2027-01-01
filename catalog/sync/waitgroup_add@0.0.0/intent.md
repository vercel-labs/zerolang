# sync/waitgroup_add@0.0.0

Overflow- and underflow-safe WaitGroup counter update (`0 <= count, delta <= 0x7ffffffe`).

- `is_done == 0`: adds `delta` to `cnt[0]` if `cnt[0] + delta <= 0x7ffffffe`, returning the new count.
- `is_done != 0`: subtracts `delta` from `cnt[0]` if `cnt[0] >= delta`, returning the new count (`0` means all waiters can wake).
- Returns `0x7fffffff` without modifying memory on overflow, underflow, or out-of-range state.
