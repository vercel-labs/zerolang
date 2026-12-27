# json-wasm/classify_token@0.0.0

Classify the first byte of `[buf, buf + len)` into a JSON token kind (`0` empty, `1..11` punctuation/literal/number, or `-1` invalid).

- Export: `classify_token` with signature `(i32 buf, i32 len) -> i32 kind` on `wasm32-core` (`zerolang-wasm32-leaf-v1`).
- Bounds: Accepts `[buf, buf + len)` per `entry_preconditions` (`max_len: 4096`).
- Linear memory: 1 page (min=1, max=1, unshared), zero host imports, `side_effect_class: "pure"`.
- Parity counterpart of `json/classify_token@0.0.0`.
