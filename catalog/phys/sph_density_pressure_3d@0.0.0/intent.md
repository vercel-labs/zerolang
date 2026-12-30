# phys/sph_density_pressure_3d

3D Smoothed Particle Hydrodynamics (SPH) fluid step: Pass 1 computes Poly6 kernel density `rho` and Tait/ideal-gas pressure `P = max(0, k*(rho - rest_rho))`; Pass 2 computes symmetric Spiky pressure-gradient + Laplacian viscosity accelerations. Pinned-FP Tier 0.
