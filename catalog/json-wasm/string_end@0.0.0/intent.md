# json-wasm/string_end@0.0.0

Scan an RFC 8259 JSON string at `[buf, buf + len)` validating control bytes and escapes (`\uXXXX` included), returning the offset after the closing quote or `-1`.

- Export: `string_end` with signature `(i32 buf, i32 len) -> i32 end_offset` on `wasm32-browser` (`zerolang-wasm32-browser-v1`).
- Bounds: Accepts `[buf, buf + len)` per `entry_preconditions` (`max_len: 4096`).
- Linear memory: 1 page (min=1, max=1, unshared), zero host imports, `side_effect_class: "pure"`.
- Parity counterpart of `json/string_end@0.0.0`.
