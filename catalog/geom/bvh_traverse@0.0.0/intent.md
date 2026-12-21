# geom/bvh_traverse@0.0.0

Traverses a 32-byte-node BVH2 tree iteratively using a caller-supplied 64-entry u32 stack buffer, intersecting internal AABBs with a NaN-safe Kay-Kajiya slab test and leaf triangles with double-sided Moller-Trumbore. Writes the closest hit `(t, u, v, prim_id)` and unnormalized geometric normal `cross(e1, e2)` to `hit_out`.
