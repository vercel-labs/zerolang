# codec-wasm/b64_is_valid@0.0.0

Return `1` if `[buf, buf + len)` is valid standard RFC 4648 Base64 (length multiple of 4, `[A-Za-z0-9+/]`, optional `=`/`==` padding strictly at the end), else `0`.

- Export: `b64_is_valid` with signature `(i32 buf, i32 len) -> i32 valid` on `wasm32-core` (`zerolang-wasm32-leaf-v1`).
- Bounds: Accepts `[buf, buf + len)` per `entry_preconditions` (`max_len: 4096`).
- Linear memory: 1 page (min=1, max=1, unshared), zero host imports, `side_effect_class: "pure"`.
- Parity counterpart of `codec/b64_is_valid@0.0.0`.
