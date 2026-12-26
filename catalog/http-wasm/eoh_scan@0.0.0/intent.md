# http-wasm/eoh_scan@0.0.0

Scan `[buf, buf + len)` for the first `\r\n\r\n` end-of-headers delimiter, returning the byte offset immediately after it or `-1`.

- Export: `eoh_scan` with signature `(i32 buf, i32 len) -> i32 body_offset` on `wasm32-core` (`zerolang-wasm32-leaf-v1`).
- Bounds: Accepts `[buf, buf + len)` per `entry_preconditions` (`max_len: 4096`).
- Linear memory: 1 page (min=1, max=1, unshared), zero host imports, `side_effect_class: "pure"`.
- Parity counterpart of `http/eoh_scan@0.0.0`.
