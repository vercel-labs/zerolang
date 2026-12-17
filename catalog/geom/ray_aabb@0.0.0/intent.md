# geom/ray_aabb@0.0.0

Intersects a 3D ray with an axis-aligned bounding box using the branch-free Kay-Kajiya slab test. NaNs produced by `0 * inf` on axis-aligned boundary rays are suppressed by keeping the running finite bounds as the second operand of `maxss` and `minss`.
