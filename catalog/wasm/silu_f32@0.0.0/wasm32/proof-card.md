# Proof Card: wasm/silu_f32@0.0.0 (wasm32-browser)

- Static verifier: `zero verify-wasm-leaf --target wasm32-browser` (`verified`, 2 bounded loops `step = 4` and `step = 1`, Fixed SIMD128)
- Proof tier: `verified` (`<= 1e-5` abs/rel tolerance vs `f64` oracle + in-place alias & canary tests; `zerolang-wasm32-browser-v1`)
- Runtime speed: `not measured`
