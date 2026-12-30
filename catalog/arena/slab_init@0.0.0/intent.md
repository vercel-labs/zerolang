# arena/slab_init@0.0.0

Initializes a 16-byte index-only `slab_hdr_v1` header (`cap`, `used=0`, `bump_next=0`, `free_head=0xffffffff`) for `1 <= cap <= 4096`, returning `0` on success or zeroing all fields and returning `-22` (`-EINVAL`) otherwise.

- O(1) straight-line initialization (lazy bump before freelist), 0 stack bytes, zero in-memory pointers.
- Identical semantics across `x86_64`, `arm64`, and `wasm32`.
