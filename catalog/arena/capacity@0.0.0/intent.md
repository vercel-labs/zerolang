# arena/capacity@0.0.0

Returns the total backing capacity (`end - base`, or `0` if `end < base`) of a 24-byte `arena_v1` header without modifying it.

- Pure, straight-line, 0 stack bytes, 0 callee-saved registers modified.
- Identical semantics across `x86_64`, `arm64`, and `wasm32`.
