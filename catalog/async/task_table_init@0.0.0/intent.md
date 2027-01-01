# async/task_table_init@0.0.0

Initializes a sans-I/O task-state table `states[0 .. n)` (`0 <= n <= 256`) to `0` (`FREE`) and returns `n`.

- `states`: read-write byte buffer of at least `n` bytes; bytes outside `[0, n)` are never modified.
- `n`: number of task slots (`0 <= n <= 256`).
- On `wasm32`, inputs outside the contract bounds (`n > 256` or `states > 65280`) return `0` without touching linear memory.
