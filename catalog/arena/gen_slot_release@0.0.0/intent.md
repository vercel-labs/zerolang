# arena/gen_slot_release@0.0.0

Releases a live generational handle in `slots: u32[cap]` (`1 <= cap <= 4096`). Unpacks `idx` and `gen`, verifies `idx < cap`, `1 <= gen <= 0x7fffffff`, and `slots[idx] == ((gen << 1) | 1)`. Clears the live bit (`slots[idx] = gen << 1`) and returns `0`, or leaves memory untouched and returns `-22` (`-EINVAL`) on stale generation, double-free, or invalid argument.

- O(1) straight-line, 0 stack bytes, ABA / double-free safe.
- Identical semantics across `x86_64`, `arm64`, and `wasm32`.
