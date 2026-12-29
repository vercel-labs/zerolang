# music/onset_flux_f32@0.0.0

Compute half-wave rectified spectral flux `sum_{k=0..bins-1} max(0, cur[k] - prev[k])` over `bins` (`<= 2048`) `f32` magnitude bins, updating `prev[0..bins)` in-place with `cur[0..bins)` and writing the resulting `f32` flux to `out_flux[0..4]`.

- Fails closed (`-1`) without modifying `prev` or `out_flux` if `bins > 2048`; otherwise returns `bins`.
