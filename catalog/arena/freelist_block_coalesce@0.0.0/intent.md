# arena/freelist_block_coalesce@0.0.0

Coalesces two adjacent free block headers (`hdr_pair[0] = left`, `hdr_pair[8] = right`, bit 0 = used flag). When both blocks are non-zero and free (`(left & 1) == 0 && (right & 1) == 0`) and `left + right` does not overflow 64 bits, writes `hdr_pair[0] = left + right`, `hdr_pair[8] = 0`, and returns `left + right`. Returns `0` if either block is zero or allocated (leaving memory untouched), or `0xffffffffffffffff` (`UINT64_MAX`) on 64-bit overflow (leaving memory untouched).

- O(1) straight-line, 0 stack bytes, zero in-memory pointers.
- Identical semantics across `x86_64`, `arm64`, and `wasm32`.
