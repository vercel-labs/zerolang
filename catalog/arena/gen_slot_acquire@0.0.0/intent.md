# arena/gen_slot_acquire@0.0.0

Acquires free slot `idx` in a generational handle table `slots: u32[cap]` (`1 <= cap <= 4096`). Each entry packs `(gen << 1) | live_bit`. Increments the 31-bit generation (wrapping `0 -> 1`), marks the slot live, and returns the packed 64-bit handle `(gen << 32) | idx`, or `0` if `cap`/`idx` is invalid or the slot is already live.

- O(1) straight-line, 0 stack bytes, ABA / stale-handle safe.
- Identical semantics across `x86_64`, `arm64`, and `wasm32`.
