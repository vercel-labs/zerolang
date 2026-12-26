# Proof Card: wasm/im2col_tile_f32@0.0.0 (wasm32-browser)

- Static verifier: `zero verify-wasm-leaf --target wasm32-browser` (`verified`, 4 nested bounded loops, `zerolang-wasm32-browser-v1`)
- Proof tier: `verified` (bit-exact padding/address-map oracle across stride 1/2, pad 0/1, odd `H×W`, tile seams & guard canaries)
- Runtime speed: `not measured`
