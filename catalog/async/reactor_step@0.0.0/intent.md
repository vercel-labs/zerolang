# async/reactor_step@0.0.0

Sans-I/O readiness event dispatch pass over `n_ev` poll events (`0 <= n_ev <= 256`) and `n_tasks` task slots (`0 <= n_tasks <= 256`).

- For each event `i` with `fd_events[i] != 0` and `tid = fd_tasks[i] < n_tasks`, if `states[tid] == WAITING (3)`, wakes `states[tid] = READY (1)` and increments `woken`.
- Returns total tasks woken (`0 .. n_ev`).
