# async/cancel_tree_mark@0.0.0

Structured cancellation propagation over a task tree `parent[0 .. n)` (`u32`, `0xffffffff` for root) and `flags[0 .. n)` (`u8`, bit 0 = `CANCEL_REQ`).

- If `root >= n`, returns `0` leaving all memory unchanged.
- Otherwise sets bit 0 on `flags[root]` and sweeps `i = 0 .. n-1`, propagating bit 0 to every child whose `parent[i] < n` has bit 0 set; returns total newly marked nodes (`0 .. n`).
- On `wasm32`, inputs outside `n <= 256`, `parent <= 64512`, `flags <= 65280` return `0` without touching linear memory.
