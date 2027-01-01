# sync/condvar_signal@0.0.0

Futex condition-variable signal / broadcast (`hdr[0] = seq`, `hdr[1] = waiters`, `16` bytes).

- Always increments `hdr[0] = seq + 1`.
- If `hdr[1] == 0`, returns `0`.
- If `broadcast != 0`, resets `hdr[1] = 0` and returns `pre.waiters`.
- Otherwise decrements `hdr[1] = pre.waiters - 1` and returns `1`.
