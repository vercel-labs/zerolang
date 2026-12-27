# geom/ray_heightfield@0.0.0

Intersects a 3D ray with a 2D row-major float32 heightfield using adaptive height-gap raymarching (`max_steps` bounded), bilinear elevation interpolation, 6-step binary bisection refinement, and analytical bilinear surface normal computation. Writes `(t_hit, hit_y, gx, gz, nx, ny, nz, 0)` to `hit_out` and returns `1` on hit or `0` on miss.
