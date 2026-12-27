# shade/fbm_ridged_2d@0.0.0

Evaluates a rotated multi-octave hybrid fBm + ridged multifractal in 2D with optional slope-weighted hydraulic erosion damping (`w = amp / (1 + erosion_k * |grad|^2)`) and exact world-space analytical derivatives via tracked orthogonal octave rotation. Returns `(height, dh/dx, dh/dy, ridge_acc)`.
