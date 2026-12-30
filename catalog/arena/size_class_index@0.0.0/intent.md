# arena/size_class_index@0.0.0

Maps an allocation byte size (`1..65536`) to a segregated-list power-of-two size class index (`0..12`, 16-byte minimum quantum: class `0` = `1..16`, class `1` = `17..32`, ..., class `12` = `32769..65536`). Returns `0xffffffffffffffff` (`UINT64_MAX`) if `size == 0` or `size > 65536`.

- Pure, O(1) straight-line (4-step binary search), 0 stack bytes, 0 callee-saved registers modified.
- Identical semantics across `x86_64`, `arm64`, and `wasm32`.
