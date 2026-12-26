# shade/sky_atmosphere@0.0.0

Evaluates physical Rayleigh + Henyey-Greenstein Mie sky radiance with a smooth C-infinity multi-lobe sun corona (eliminating binary-disc reflection speckle when `sun_strength = 0`) when `atm_params.x <= 0`, or finite-distance analytical height-exponential aerial perspective `(inscatter_r, inscatter_g, inscatter_b, transmittance)` when `atm_params.x > 0`.
