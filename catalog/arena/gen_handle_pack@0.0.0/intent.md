# arena/gen_handle_pack@0.0.0

Packs a 32-bit slot index `idx` (`0..0xffffffff`) and 31-bit non-zero generation `gen` (`1..0x7fffffff`) into a 64-bit generational handle `(gen << 32) | idx`, returning `0` (invalid handle) if either argument is out of range.

- Pure, straight-line, 0 stack bytes, 0 callee-saved registers modified.
- Identical semantics across `x86_64`, `arm64`, and `wasm32`.
