# time-wasm/rfc3339_date_valid@0.0.0

Validate that `[buf, buf + len)` is an exact 10-byte RFC 3339 full-date (`YYYY-MM-DD`) with valid Gregorian month and leap-year day bounds, returning `1` or `0`.

- Export: `rfc3339_date_valid` with signature `(i32 buf, i32 len) -> i32 valid` on `wasm32-browser` (`zerolang-wasm32-browser-v1`).
- Bounds: Accepts `[buf, buf + len)` per `entry_preconditions` (`max_len: 4096`).
- Linear memory: 1 page (min=1, max=1, unshared), zero host imports, `side_effect_class: "pure"`.
- Parity counterpart of `time/rfc3339_date_valid@0.0.0`.
