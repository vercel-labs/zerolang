# json-wasm/number_end@0.0.0

Scan an RFC 8259 JSON number at `[buf, buf + len)` stopping at EOF or a JSON delimiter, returning the offset after the number or `-1`.

- Export: `number_end` with signature `(i32 buf, i32 len) -> i32 end_offset` on `wasm32-browser` (`zerolang-wasm32-browser-v1`).
- Bounds: Accepts `[buf, buf + len)` per `entry_preconditions` (`max_len: 4096`).
- Linear memory: 1 page (min=1, max=1, unshared), zero host imports, `side_effect_class: "pure"`.
- Parity counterpart of `json/number_end@0.0.0`.
