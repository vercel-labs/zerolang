# git/pack_num_objects_be@0.0.0

Decodes the big-endian 32-bit object count at `buf[8..12]` of a valid Git `PACK` v2/v3 header (`len >= 12`, `buf[0..4] == "PACK"`, big-endian version `buf[4..8]` in `{2, 3}`), returning `0` on short or invalid headers.

- Pure, straight-line, 0 stack bytes, 0 callee-saved registers modified.
- Identical semantics across `x86_64`, `arm64`, and `wasm32`.
