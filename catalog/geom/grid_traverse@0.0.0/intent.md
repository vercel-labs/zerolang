# geom/grid_traverse@0.0.0

Traverses a uniform 3D byte voxel grid using the Amanatides-Woo 3D DDA algorithm bounded by `max_steps`. Clips the ray against the grid AABB, marches voxel by voxel, and writes `(t, ix, iy, iz)` plus entry face normal to `hit_out` on the first non-zero voxel.
