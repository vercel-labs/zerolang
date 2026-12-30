# arena/gen_slot_is_live@0.0.0

Checks whether a 64-bit generational handle is currently live in `slots: u32[cap]` (`1 <= cap <= 4096`). Returns `1` iff `idx < cap`, `1 <= gen <= 0x7fffffff`, and `slots[idx] == ((gen << 1) | 1)`, else `0`.

- Pure, O(1) straight-line, 0 stack bytes, stale-handle safe.
- Identical semantics across `x86_64`, `arm64`, and `wasm32`.
