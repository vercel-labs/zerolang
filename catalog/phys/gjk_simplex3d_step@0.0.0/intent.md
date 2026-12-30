# phys/gjk_simplex3d_step

3D GJK narrowphase simplex Voronoi evolution step for line segment (`count=2`), triangle (`count=3`), and tetrahedron (`count=4`). Updates the reduced simplex in-place, writes the next search direction toward the origin, and returns `1` if the tetrahedron encloses the origin (`0` otherwise). Pinned-FP Tier 0.
