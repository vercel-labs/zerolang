# async/timer_wheel_step@0.0.0

Deterministic virtual-clock timer-wheel expiration pass over `n` task slots (`0 <= n <= 256`).

- `deadlines`: read-only `u64[256]` workspace of timer deadlines in nanoseconds.
- `states`: read-write `u8[n]` task-state table where bit 7 (`0x80`) marks `TIMER_ARMED` and bits 0..6 hold the task state (`0..5`).
- For each `i` with `(states[i] & 0x80) != 0` and `deadlines[i] <= now_ns`: clears bit 7, wakes `WAITING (3)` to `READY (1)`, and increments `fired`.
- Returns total fired timers (`0 .. n`).
