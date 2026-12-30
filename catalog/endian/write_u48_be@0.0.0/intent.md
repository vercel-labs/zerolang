# endian/write_u48_be@0.0.0

Writes the low 48 bits of `value` as 6 big-endian bytes to `dst` (unaligned allowed) and returns `6`.

- Straight-line, 0 stack bytes, 0 callee-saved registers modified.
- Identical semantics across `x86_64`, `arm64`, and `wasm32`.
