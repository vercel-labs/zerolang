# phys/contact_impulse_step_3d

3D Sequential-Impulse (PGS) contact constraint solver step with non-negative accumulated normal impulse clamping (`Jn >= 0`) and Coulomb friction (`|Jt| <= mu * Jn`). Updates linear/angular velocities of both bodies and accumulated impulses in-place. Pinned-FP Tier 0.
