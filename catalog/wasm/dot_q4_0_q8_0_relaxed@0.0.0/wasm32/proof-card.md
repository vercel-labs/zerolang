# Proof Card: wasm/dot_q4_0_q8_0_relaxed@0.0.0 (wasm32-browser + relaxed-simd)

- Static verifier: `zero verify-wasm-leaf --target wasm32-browser --wasm-features relaxed-simd` (`verified`, 1 bounded loop)
- Proof tier: `verified` (parameter-independent across all 8 W3C `(rSwizzle, rIdot, rIdotAdd)` tuples + V8 + live Z3 `PROVED` on 32-element block identity + 64 KiB untouched security tests)
- Runtime speed: `not measured`
