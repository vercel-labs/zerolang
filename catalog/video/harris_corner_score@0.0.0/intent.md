# harris_corner_score@0.0.0

Compute the exact integer 3x3 Harris corner response `R = 25 * (Sxx * Syy - Sxy * Sxy) - (Sxx + Syy)^2` (`k = 0.04`) at the center of a 5x5 grayscale patch `patch[0..25)`. For each interior pixel `(x, y)` with `x, y in 1..3`, computes central gradients `Ix = patch[5*y+x+1] - patch[5*y+x-1]` and `Iy = patch[5*(y+1)+x] - patch[5*(y-1)+x]` and accumulates `Sxx = sum(Ix^2)`, `Syy = sum(Iy^2)`, `Sxy = sum(Ix*Iy)` in exact 64-bit signed arithmetic. Returns positive `R` for corners, negative `R` for edges, and `0` for flat regions. Pure read-only routine.
