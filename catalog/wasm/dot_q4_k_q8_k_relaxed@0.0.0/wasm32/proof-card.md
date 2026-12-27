# Proof Card: wasm/dot_q4_k_q8_k_relaxed@0.0.0 (wasm32-browser + relaxed-simd)

- Static verifier: `zero verify-wasm-leaf --target wasm32-browser --wasm-features relaxed-simd` (`verified`, 2 nested bounded loops)
- Proof tier: `verified` (parameter-independent across all 8 W3C `(rSwizzle, rIdot, rIdotAdd)` tuples + V8 + live Z3 `PROVED` on 32-element sub-block + 64 KiB untouched security tests)
- Runtime speed: `not measured`
