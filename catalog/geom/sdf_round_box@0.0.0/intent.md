# geom/sdf_round_box@0.0.0

Evaluates the exact signed distance from a 3D point `p` to an axis-aligned rounded box centered at the origin with half-extents `b` and corner rounding radius `r`: `length(max(abs(p) - b, 0)) + min(max(q.x, q.y, q.z), 0) - r`.

## wasm32

Reads `p` (vec4f, 16B), `half_extents` (vec4f, 16B), and `radius` (f32, 4B) at `params_in` (`<= 65500`) and writes exact signed distance to `out` (`<= 65532`), returning `0` on success or `1` on OOB.

- ABI: `(params_in: i32, out: i32) -> status: i32`.
