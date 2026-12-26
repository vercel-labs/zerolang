# crypto-wasm/chacha20_qr@0.0.0

Constant-time RFC 8439 ChaCha20 ARX quarter-round operating in-place on four 32-bit little-endian words at `[state, state + 16)`, returning `0` on success or `-1` if `state > 65520`.

- Export: `chacha20_qr` with signature `(i32 state) -> i32 ok` on `wasm32-browser` (`zerolang-wasm32-browser-v1`).
- Bounds: Accepts any `state <= 65520` (16-byte span within the 65536-byte linear memory page). If `state > 65520`, performs zero writes and fails closed with `-1`.
- Linear memory: 1 page (min=1, max=1, unshared), zero host imports, `side_effect_class: "mem_write"`.
- Parity counterpart of `crypto/chacha20_qr@0.0.0`.
