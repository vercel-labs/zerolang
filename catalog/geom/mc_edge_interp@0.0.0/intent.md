# geom/mc_edge_interp

Marching Cubes voxel cell classifier and 12-edge isosurface crossing interpolator (`iso = 0.0`).

## Behavior

- `cell_in` (56 bytes): `[v0..v7 (8 f32), ox, oy, oz, dx, dy, dz (6 f32)]` in standard Lorensen/Bourke corner order:
  - `0:(0,0,0), 1:(1,0,0), 2:(1,1,0), 3:(0,1,0), 4:(0,0,1), 5:(1,0,1), 6:(1,1,1), 7:(0,1,1)`.
- `edges_out` (144 bytes): 12 `f32[3]` interpolated crossings along edges `0:(0,1), 1:(1,2), 2:(2,3), 3:(3,0), 4:(4,5), 5:(5,6), 6:(6,7), 7:(7,4), 8:(0,4), 9:(1,5), 10:(2,6), 11:(3,7)`.
- Non-crossing edges are zero-written `(0, 0, 0)`; crossing edges compute `t = clamp(va / (va - vb), 0.0, 1.0)` and write `P_a + t * (P_b - P_a)`.
- Returns the 8-bit Marching Cubes case mask (`0..255`, bit `c` set iff `v[c] < 0.0`; `0xFFFFFFFF` on Wasm OOB).

## Determinism tier

Tier 2 (pinned-FP repeatability): pure scalar IEEE-754 `f32` arithmetic agrees within `1e-5` across `x86_64`, `arm64`, and `wasm32`.
