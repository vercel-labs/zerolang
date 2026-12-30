# git/pack_is_delta_type@0.0.0

Tests whether a Git packfile object type code `t` (`0..255`) is a delta representation (`6` = `OBJ_OFS_DELTA` or `7` = `OBJ_REF_DELTA`), returning `1` or `0`.

- Pure, straight-line, 0 stack bytes, 0 callee-saved registers modified.
- Identical semantics across `x86_64`, `arm64`, and `wasm32`.
