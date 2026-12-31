# llm/gemv_q8_0_q8_0@0.0.0

Fused 2-row GGML quantized `Q8_0 × Q8_0` GEMV microkernel (`out[0] = dot(w_row0, x)`, `out[1] = dot(w_row1, x)`).

- `w`: `nb` block-interleaved 2-row `Q8_0` tiles (`68 * nb` bytes, `0 <= nb <= 120`): tile `b` holds row 0 at bytes `0..33` and row 1 at bytes `34..67`.
- `x`: `nb` `Q8_0` input blocks (`34 * nb` bytes), decoded once per block and reused across both rows.
- `out`: 8-byte `f32[2]` output buffer (disjoint from `w` and `x`). Returns `status = 0`.
