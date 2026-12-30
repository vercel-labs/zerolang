# tap/assert_abs_diff_le_u64@0.0.0

Return `1` if the unsigned absolute difference `|a - b|` is at most `tol` (overflow-free across the full `u64` range), else `0`.

- Pure, straight-line, 0 stack bytes, 0 callee-saved registers modified.
- Identical semantics across `x86_64`, `arm64`, and `wasm32`.
