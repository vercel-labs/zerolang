# ksuid/is_max@0.0.0

Tests whether all 20 bytes of a KSUID buffer are `0xff` (Max KSUID), returning `1` when max and `0` otherwise.

- Pure, straight-line, 0 stack bytes, 0 callee-saved registers modified.
- Identical semantics across `x86_64`, `arm64`, and `wasm32`.
