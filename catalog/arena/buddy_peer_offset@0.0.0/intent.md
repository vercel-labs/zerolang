# arena/buddy_peer_offset@0.0.0

Computes the buddy-allocator peer block offset `offset ^ (1 << order)` for an aligned block of size `1 << order`. Returns `0xffffffffffffffff` (`UINT64_MAX`) if `order > 60` or `offset` is not aligned to `1 << order`.

- Pure, O(1) straight-line, 0 stack bytes, 0 callee-saved registers modified.
- Identical semantics across `x86_64`, `arm64`, and `wasm32`.
