# arena/gen_handle_idx@0.0.0

Extracts the lower 32-bit slot index (`handle & 0xffffffff`) from a 64-bit generational handle `(gen << 32) | idx`.

- Pure, straight-line, 0 stack bytes, 0 callee-saved registers modified.
- Identical semantics across `x86_64`, `arm64`, and `wasm32`.
