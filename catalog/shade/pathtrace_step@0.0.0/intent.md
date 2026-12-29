# shade/pathtrace_step@0.0.0

Executes one Monte Carlo path-tracing bounce step in-place on `state` (`[L_acc(3), pad, beta(3), pad]`, 32 bytes) given `hit` (`[Le(3), pdf, f_bsdf(3), cos_theta, rr_rand, rr_max_p, min_pdf, pad]`, 48 bytes): accumulates `beta * Le`, updates throughput `beta *= f_bsdf * (max(cos_theta,0)/max(pdf,min_pdf))`, and applies unbiased Russian roulette. Returns `1` if the path survives, `0` if terminated.
