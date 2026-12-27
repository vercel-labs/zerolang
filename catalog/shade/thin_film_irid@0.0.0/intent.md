# shade/thin_film_irid@0.0.0

Evaluates optical thin-film interference RGB fringes (`0.5 + 0.5*cos(cos_theta*film_k + phase)`) weighted by grazing factor `w = (1 - clamp(cos_theta, 0, 1))^2`, returning `(r, g, b, w)` in `xmm0`.
