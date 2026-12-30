# phys/xpbd_tetra_volume_solve

XPBD soft-body tetrahedral volume preservation constraint (`C = det(p1-p0, p2-p0, p3-p0) - rest_vol6`). Computes exact cross-product gradients `g0..g3`, updates accumulated Lagrange multiplier `lambda`, and projects all 4 vertices in-place. Pinned-FP Tier 0.
