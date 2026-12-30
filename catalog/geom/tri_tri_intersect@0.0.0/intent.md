# geom/tri_tri_intersect

Robust 3D triangle-triangle half-space intersection classifier for CSG mesh booleans, built on exact promoted IEEE-754 `f64` orientation predicates (`deps.json` -> `orient3d_exact`).

## Behavior

Reads two 3D triangles `T_a = (a0, a1, a2)` and `T_b = (b0, b1, b2)` packed as 18 `f32` (72 bytes) from `tris_in`, writes 3 `u32` `[classification, a_signs, b_signs]` (12 bytes) to `out`, and returns `0` (`1` on Wasm OOB):
- Each 2-bit field `(signs >> (2*k)) & 3` encodes the exact `f64` side of vertex `k` against the opposite triangle's plane (`0` = on plane, `1` = positive, `2` = negative).
- `classification`: `0` = strictly separated by a triangle plane (disjoint), `1` = coplanar (`a_signs == 0`), `2` = straddling/touching planes (intersection candidate).

## Determinism tier

Tier 1 (cross-ISA bit-exact): promoted IEEE-754 `f64` cross/dot predicates without FMA produce bit-identical classification and sign masks across `x86_64`, `arm64`, and `wasm32`.
