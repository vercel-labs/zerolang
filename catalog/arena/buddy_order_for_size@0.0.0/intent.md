# arena/buddy_order_for_size@0.0.0

Computes the smallest buddy-allocator block order `order >= min_order` such that `(1 << order) >= size` (with `min_order <= 30` and `size <= (1 << 30)`, i.e. up to 1 GiB blocks). Returns `order` (`0..30`) on success, or `-22` (`-EINVAL`) if `min_order > 30` or `size > (1 << 30)`.

- Pure, O(1) straight-line (5-step binary search), 0 stack bytes, 0 callee-saved registers modified.
- Identical semantics across `x86_64`, `arm64`, and `wasm32`.
