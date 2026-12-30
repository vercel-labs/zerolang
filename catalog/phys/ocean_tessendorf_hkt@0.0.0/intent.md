# phys/ocean_tessendorf_hkt

Tessendorf (2001) FFT ocean wave time-evolution spectrum kernel `h~(k,t) = h0(k)e^{i*omega*t} + conj(h0(-k))e^{-i*omega*t}` plus choppy-wave horizontal displacement spectra `(Dx~, Dz~) = -i * k_hat * h~`. Uses a `< 1 ULP` quadrant-reflected minimax `sincos` polynomial for exact bit-for-bit parity across x86-64, AArch64, and wasm32 (Pinned-FP Tier 0).
