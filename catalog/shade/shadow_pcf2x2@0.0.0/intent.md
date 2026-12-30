# shade/shadow_pcf2x2@0.0.0

Evaluates a depth-biased 2x2 bilinear Percentage-Closer Filtering (PCF) shadow map comparison `(ref_depth - bias <= d_ij)` over an `f32` shadow map (`npixels * 4` bytes), writing shadow visibility in `[0.0, 1.0]` to `dst` (4 bytes) with pinned IEEE-754 f32 agreement across x86-64, arm64, and wasm32.
