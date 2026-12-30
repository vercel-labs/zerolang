# shade/camera_exposure@0.0.0

Computes SBS physically-based camera exposure multiplier `dst[0] = (ec_scale * (t * S)) / ((N * N) * 120.0)` and saturation luminance `dst[1] = ((N * N) * 120.0) / (t * S)` from `params = [aperture_N, shutter_s, iso_S, ec_scale]` (`float32[4]`, 16 bytes) across x86-64, arm64, and wasm32.
