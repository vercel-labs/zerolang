# arena/slab_free@0.0.0

O(1) slot deallocation for an index-only `slab_hdr_v1` header (16B) and intrusive `u32[cap]` next-free table (`next_tbl`). Detects out-of-range indices, corrupt headers, unallocated slots, and double-frees (`next_tbl[idx] != 0xfffffffe`), pushing `idx` onto `free_head` and decrementing `used`. Returns `0` on success or `-22` (`-EINVAL`) on rejection without modifying state.

- Zero loops, O(1), 0 stack bytes, zero in-memory pointers.
- Identical semantics across `x86_64`, `arm64`, and `wasm32`.
