# wasm/ct_memeq

Constant-time equality check of two buffers `[a, a + len)` and `[b, b + len)` in linear memory (requires `len <= 4096` and `a, b <= 61440`, returning `0` on out-of-range inputs and `1` on equal or empty spans). Pure `wasm32-core` parity for `crypto/ct_memeq`.
