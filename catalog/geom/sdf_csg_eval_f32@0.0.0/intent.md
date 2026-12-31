# geom/sdf_csg_eval_f32@0.0.0

Evaluates 5 CSG operations on signed distance pairs `(da, mat_a)` and `(db, mat_b)` with smooth polynomial material blending and knife plane-slice cutting:

- `op = 0`: Hard or polynomial smooth Union (`smooth_k > 0`: IQ quadratic `smin` with smooth `blend_h` and `mat_out = mix(mat_a, mat_b, blend_h)`).
- `op = 1`: Hard or polynomial smooth Subtract `A \ B` (`max(da, -db)` / `smax`, preserving `mat_a`).
- `op = 2`: Hard or polynomial smooth Intersect `A ∩ B` (`max(da, db)` / `smax`, blending `mat_a` & `mat_b`).
- `op = 3`: Chamfer Union (`min(min(da, db), (da + db - chamfer_r) * sqrt(0.5))`).
- `op = 4`: Knife Plane-Slice Cut (`max(da, slice_gap * 0.5 - abs(db))`, splitting `A` cleanly along cutting plane `db` with kerf width `slice_gap`).

- `a_in`: readable 8-byte `[da:f32, mat_a:f32]`.
- `b_in`: readable 8-byte `[db:f32, mat_b:f32]`.
- `params`: readable 16-byte `[op:u32, smooth_k:f32, chamfer_r:f32, slice_gap:f32]`.
- `out_res`: writable 12-byte `[dist:f32, blend_h:f32, mat_out:f32]`.
- Returns `0` on valid `op <= 4`, `1` on invalid `op > 4`.
