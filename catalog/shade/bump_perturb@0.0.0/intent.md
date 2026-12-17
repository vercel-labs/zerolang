# shade/bump_perturb@0.0.0

Perturbs a unit surface normal `N` using Mikkelsen surface-gradient bump mapping: projects `grad_h` onto the tangent plane `g_surf = grad_h - dot(grad_h, N) * N` and returns `normalize(N - strength * g_surf)`.
