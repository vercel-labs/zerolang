# video/av1_cdef_filter_block@0.0.0

Applies the exact AV1 Bitstream Specification §7.15 Constrained Directional Enhancement Filter (CDEF) to an `8×8` luma/chroma block from a `12×12` padded neighborhood: 8 directional tap geometries (`dir ∈ 0..7`), exact `constrain(diff, strength, damping)` nonlinear edge-preserving function, `Cdef_Pri_Taps[pri_str & 1]`, `Cdef_Sec_Taps`, exact `(8 + sum - (sum < 0)) >> 4` rounding, and `[min_v, max_v]` neighborhood clipping.

## Signature
`(src12: ptr<u8>, params: ptr<u8>, out8: ptr<u8>) -> i64`
- `src12` (`read`, `align: 1`, `144` bytes): `12×12` padded u8 block (target `8×8` at rows `2..9`, cols `2..9`).
- `params` (`read`, `align: 4`, `20` bytes = `5 × u32`): `{ dir (0..7), pri_str (0..63), sec_str (0..63), pri_damp (3..6), sec_damp (3..6) }`.
- `out8` (`write`, `align: 1`, `64` bytes): tightly packed `8×8` filtered u8 output block.
- Returns `64` on success, or `-1` on invalid parameters.
