# arena/slab_alloc@0.0.0

O(1) slot allocation from an index-only `slab_hdr_v1` header (16B) and intrusive `u32[cap]` next-free table (`next_tbl`). Pops from `free_head` if non-empty, else bumps `bump_next`, marking `next_tbl[idx] = 0xfffffffe` (LIVE). Returns slot index (`0..cap-1`), `-11` (`-EAGAIN`) if full, or `-22` (`-EINVAL`) on corrupt header/freelist.

- Zero loops, O(1), 0 stack bytes, zero in-memory pointers.
- Identical semantics across `x86_64`, `arm64`, and `wasm32`.
