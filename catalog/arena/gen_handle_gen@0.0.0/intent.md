# arena/gen_handle_gen@0.0.0

Extracts the upper 32-bit generation counter (`handle >> 32`) from a 64-bit generational handle `(gen << 32) | idx`.

- Pure, straight-line, 0 stack bytes, 0 callee-saved registers modified.
- Identical semantics across `x86_64`, `arm64`, and `wasm32`.
