# Proof Card: wasm/flash_attn_f32@0.0.0 (wasm32-browser)

- Static verifier: `zero verify-wasm-leaf --target wasm32-browser` (`verified`, 8 bounded loops, Fixed SIMD128)
- Proof tier: `verified` (`<= 1e-4` abs/rel tolerance vs `f64` naive attention + all-masked `-Inf`, masked-prefix → valid transition, odd `head_dim`, and 64 KiB untouched security tests)
- Runtime speed: `not measured`
