# llm/rmsnorm_f32

RMSNorm over an `f32` vector: `out[i] = (x[i] * inv_rms) * w[i]`, where `inv_rms = 1.0f / sqrt((sum_{j=0..n-1} x[j]^2) / float(n) + eps)`.

Inputs: `x: ptr<ro, 4*n>`, `w: ptr<ro, 4*n>`, `out: ptr<wo, 4*n>`, `n: 0..4096`, `eps_bits: u32` (IEEE-754 binary32 bit pattern of `eps`).
Two-rounding IEEE-754 RNE scalar arithmetic, bit-identical across `x86_64`, `arm64`, and `wasm32`.
Clean-room implementation; returns `status = 0` and leaves all memory outside `[out, out + 4*n)` untouched.
