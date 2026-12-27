# json-wasm/is_literal@0.0.0

Match an exact RFC 8259 keyword literal at `[buf, buf + len)` followed by EOF or a JSON delimiter: `1` (`true`), `2` (`false`), `3` (`null`), or `0`.

- Export: `is_literal` with signature `(i32 buf, i32 len) -> i32 literal_kind` on `wasm32-core` (`zerolang-wasm32-leaf-v1`).
- Bounds: Accepts `[buf, buf + len)` per `entry_preconditions` (`max_len: 4096`).
- Linear memory: 1 page (min=1, max=1, unshared), zero host imports, `side_effect_class: "pure"`.
- Parity counterpart of `json/is_literal@0.0.0`.
