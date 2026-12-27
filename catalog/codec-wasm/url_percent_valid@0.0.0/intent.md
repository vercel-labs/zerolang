# codec-wasm/url_percent_valid@0.0.0

Return `1` if every `'%'` escape in `[buf, buf + len)` is followed by two valid ASCII hex digits (`[0-9A-Fa-f]`, RFC 3986), else `0`.

- Export: `url_percent_valid` with signature `(i32 buf, i32 len) -> i32 valid` on `wasm32-core` (`zerolang-wasm32-leaf-v1`).
- Bounds: Accepts `[buf, buf + len)` per `entry_preconditions` (`max_len: 4096`).
- Linear memory: 1 page (min=1, max=1, unshared), zero host imports, `side_effect_class: "pure"`.
- Parity counterpart of `codec/url_percent_valid@0.0.0`.
