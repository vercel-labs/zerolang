# Proof Card: wasm/bounded_wait32@0.0.0 (wasm32-browser-threads)

- Static verifier: `zero verify-wasm-leaf --target wasm32-browser-threads --worker-only` (`verified`, 179 bytes, 60 instructions, 1 bounded loop)
- Proof tier: `proved` (`zerolang-spec-v1` + `proof/wasm32/proof.json`, `concurrency_model: interference-havoc`, `blocking_context: worker`, Z3 4.13.3, 12 VCs)
- Runtime speed: `not measured`
