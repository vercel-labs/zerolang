# compress-wasm/zlib_hdr_valid@0.0.0

Validate an RFC 1950 zlib stream header at `[buf, buf + len)`, returning `2`, `6` (with FDICT), or `0` if invalid or truncated.

- Export: `zlib_hdr_valid` with signature `(i32 buf, i32 len) -> i32 hdr_len` on `wasm32-core` (`zerolang-wasm32-leaf-v1`).
- Bounds: Accepts `[buf, buf + len)` per `entry_preconditions` (`max_len: 4096`).
- Linear memory: 1 page (min=1, max=1, unshared), zero host imports, `side_effect_class: "pure"`.
- Parity counterpart of `compress/zlib_hdr_valid@0.0.0`.
