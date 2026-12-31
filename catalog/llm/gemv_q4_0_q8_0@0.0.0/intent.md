# llm/gemv_q4_0_q8_0@0.0.0

Fused 2-row GGML quantized `Q4_0 × Q8_0` GEMV microkernel (`out[0] = dot(w_row0, x)`, `out[1] = dot(w_row1, x)`).

- `w`: `nb` block-interleaved 2-row `Q4_0` tiles (`36 * nb` bytes, `0 <= nb <= 120`): tile `b` holds row 0 at bytes `0..17` and row 1 at bytes `18..35` (split-half GGML nibble order: low nibbles `0..15`, high nibbles `16..31`, offset by `-8`).
- `x`: `nb` `Q8_0` input blocks (`34 * nb` bytes), decoded once per block and reused across both rows.
- `out`: 8-byte `f32[2]` output buffer (disjoint from `w` and `x`). Returns `status = 0`.
