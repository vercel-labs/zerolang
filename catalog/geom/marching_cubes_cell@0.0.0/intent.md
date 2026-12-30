# geom/marching_cubes_cell

Watertight volumetric/SDF voxel cell isosurface polygonizer (`iso = 0.0`) using the canonical 6-tetrahedra Kuhn decomposition around the cube main diagonal `(0 -> 6)`, depending on `geom/mc_edge_interp` for the shared Lorensen/Bourke 8-corner layout and crossing formula.

## Behavior

- `cell_in` (56 bytes): `[v0..v7 (8 f32), ox, oy, oz, dx, dy, dz (6 f32)]` in Lorensen/Bourke corner order `0..7`.
- `tris_out` (432 bytes): up to 12 outward-oriented (CCW) triangles (`f32[9]` = 36 bytes each).
- Decomposes the cell into the 6 positively oriented Kuhn tetrahedra `(0,5,1,6), (0,1,2,6), (0,2,3,6), (0,3,7,6), (0,7,4,6), (0,4,5,6)`, partitions each tetrahedron's 4 corners into inside (`val < 0`) and outside (`val >= 0`) with permutation parity tracking, and emits 0, 1, or 2 triangles per tetrahedron with outward normals pointing from negative to positive SDF values.
- Returns the emitted triangle count (`0..12`; `0xFFFFFFFF` on Wasm OOB).

## Determinism tier

Tier 2 (pinned-FP repeatability): pure scalar IEEE-754 `f32` arithmetic agrees within `1e-5` across `x86_64`, `arm64`, and `wasm32`.
