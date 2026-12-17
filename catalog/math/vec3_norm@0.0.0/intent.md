# math/vec3_norm@0.0.0

Normalizes a 3D vector `(x, y, z, 0)` in `xmm0` to unit length, returning `(0, 0, 0, 0)` when `x^2 + y^2 + z^2 <= 1e-30` or NaN.
