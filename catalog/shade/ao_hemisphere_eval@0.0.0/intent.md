# shade/ao_hemisphere_eval@0.0.0

Evaluates cosine- and range-weighted hemisphere ambient occlusion over `nsamples` sample records `[dx, dy, dz, occluded]` (`nsamples * 16` bytes) given `cfg = [nx, ny, nz, radius, bias, intensity, 0, 0]` (32 bytes), writing visibility `ao in [0.0, 1.0]` to `dst` (4 bytes) across x86-64, arm64, and wasm32.
