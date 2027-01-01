# async/reactor_step@0.0.0

Sans-I/O readiness event dispatch pass over `n_ev` poll events (`0 <= n_ev <= 256`) and `n_tasks` task slots (`0 <= n_tasks <= 256`).

- `states`: read-write 256-byte `u8[256]` task-state table where bits `0..6` hold the task state (`0..5`) and bit 7 (`0x80`) optionally marks `TIMER_ARMED` (from `async/timer_wheel_step`).
- For each event `i` with `fd_events[i] != 0` and `tid = fd_tasks[i] < n_tasks`, if `(states[tid] & 0x7f) == WAITING (3)` (including timed-wait `0x83`), wakes `states[tid] = READY (1)` (also disarming `TIMER_ARMED`) and increments `woken`.
- Returns total tasks woken (`0 .. n_ev`).
