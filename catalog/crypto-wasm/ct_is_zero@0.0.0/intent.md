# crypto-wasm/ct_is_zero@0.0.0

Branchless constant-time check whether every byte in `[buf, buf + len)` is zero, returning `1` if all zero else `0`.

- Export: `ct_is_zero` with signature `(i32 buf, i32 len) -> i32 is_zero` on `wasm32-core` (`zerolang-wasm32-leaf-v1`).
- Bounds: Accepts `[buf, buf + len)` per `entry_preconditions` (`max_len: 4096`).
- Linear memory: 1 page (min=1, max=1, unshared), zero host imports, `side_effect_class: "pure"`.
- Parity counterpart of `crypto/ct_is_zero@0.0.0`.
