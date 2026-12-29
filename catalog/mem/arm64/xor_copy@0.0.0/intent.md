# mem-arm64/xor_copy@0.0.0

Copies `len` bytes from `src` to disjoint writable buffer `dst`, XORing each byte with `(key & 0xff)`, and returns `len`.

- Bounded loop (`max_iterations = len`), zero stack bytes, zero callee-saved registers modified.
- Requires `dst` and `src` to be disjoint; writes only `dst[0..len-1]` in any writable memory region.
