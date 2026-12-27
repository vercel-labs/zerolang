# Proof Card: wasm/gemm_tile_f32@0.0.0 (wasm32-browser)

- Static verifier: `zero verify-wasm-leaf --target wasm32-browser` (`verified`, 4 bounded loops, Fixed SIMD128)
- Proof tier: `verified` (`<= 1e-5` abs/rel tolerance vs `f64` oracle + tiled `im2col + gemm` direct `Conv2D` equivalence & canary tests)
- Runtime speed: `not measured`
