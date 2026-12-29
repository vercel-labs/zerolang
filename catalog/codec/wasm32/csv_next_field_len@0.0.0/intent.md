# codec-wasm/csv_next_field_len@0.0.0

Return the byte length of the next RFC 4180 CSV field at `[buf, buf + len)` (unquoted or quoted with `""` escapes), or `-1` on an unclosed or malformed quoted field.

- Export: `csv_next_field_len` with signature `(i32 buf, i32 len) -> i32 field_len` on `wasm32-core` (`zerolang-wasm32-leaf-v1`).
- Bounds: Accepts `[buf, buf + len)` per `entry_preconditions` (`max_len: 4096`).
- Linear memory: 1 page (min=1, max=1, unshared), zero host imports, `side_effect_class: "pure"`.
- Parity counterpart of `codec/csv_next_field_len@0.0.0`.
