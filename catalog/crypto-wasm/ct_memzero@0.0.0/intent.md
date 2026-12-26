# crypto-wasm/ct_memzero@0.0.0

Constant-time secret-memory scrubbing routine that overwrites `[buf, buf + len)` with zero bytes and returns `len`.

- Export: `ct_memzero` with signature `(i32 buf, i32 len) -> i32 written` on `wasm32-browser` (`zerolang-wasm32-browser-v1`).
- Bounds: Accepts `[buf, buf + len)` per `entry_preconditions` (`max_len: 4096`).
- Linear memory: 1 page (min=1, max=1, unshared), zero host imports, `side_effect_class: "mem_write"`.
- Parity counterpart of `crypto/ct_memzero@0.0.0`.
