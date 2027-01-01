# async/task_table_poll@0.0.0

Fair round-robin task-table poller over `states[0 .. n)` (`0 <= n <= 256`) starting at `start` (wrapping to `0` if `start >= n` or past `n-1`).

- Finds the first `READY (1)` task, transitions it in-place to `RUNNING (2)`, and returns its slot index.
- Returns `0xffffffff` without modifying memory if no task is `READY` or `n == 0`.
- On `wasm32`, inputs outside `n <= 256` and `states <= 65280` return `0xffffffff` without touching linear memory.
