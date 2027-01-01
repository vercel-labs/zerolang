# async/task_spawn@0.0.0

Allocates the lowest-index `FREE (0)` slot in `states[0 .. n)` (`0 <= n <= 256`), transitions it in-place to `READY (1)`, and returns its slot index (`0 .. n-1`), or `0xffffffff` if the table is full or empty.

- On `wasm32`, inputs outside `n <= 256` and `states <= 65280` return `0xffffffff` without touching linear memory.
