# rast/clip_tri_frustum@0.0.0

Clips a clip-space triangle `(v0, v1, v2)` against the near plane `z >= 0` using the Sutherland-Hodgman polygon clipper, writing 0, 3, or 4 `vec4f` vertices to `verts_out`.
