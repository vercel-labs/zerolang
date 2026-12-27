# Proof Card: wasm/layernorm_f32@0.0.0 (wasm32-browser)

- Static verifier: `zero verify-wasm-leaf --target wasm32-browser` (`verified`, 6 bounded loops, Fixed SIMD128)
- Proof tier: `verified` (`<= 1e-5` abs/rel tolerance vs `f64` oracle + positive-finite `eps` guard, in-place alias, oversized-`n` & canary tests)
- Runtime speed: `not measured`
