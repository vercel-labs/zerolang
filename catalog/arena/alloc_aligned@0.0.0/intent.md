# arena/alloc_aligned@0.0.0

Allocates `size` bytes aligned to power-of-two `align` from an `arena_v1` header, returning the aligned byte offset from `arena->base` (or `0xffffffffffffffff` on invalid alignment, corrupt header, overflow, or OOM without modifying the header).

- Index/offset-returning bump allocator (portable across `x86_64`, `arm64`, and `wasm32`).
- Straight-line, 0 stack bytes, 0 callee-saved registers modified.
