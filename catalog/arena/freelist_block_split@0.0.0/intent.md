# arena/freelist_block_split@0.0.0

Splits a free block header (`hdr_pair[0] = even_size`, bit 0 = used flag) to satisfy `req_size` (even, `>= 2`), writing the allocated header `req_size | 1` to `hdr_pair[0]` and the free remainder `cur - req_size` to `hdr_pair[8]` when `min_split >= 2` and `cur >= req_size + min_split` (returning remainder bytes), or allocating the whole block (`hdr_pair[0] = cur | 1`, returning `0`) otherwise. Returns `-11` (`-EAGAIN`) if `cur < req_size`, or `-22` (`-EINVAL`) if block is already live or arguments are invalid/overflowing.

- O(1) straight-line, 0 stack bytes, zero in-memory pointers.
- Identical semantics across `x86_64`, `arm64`, and `wasm32`.
