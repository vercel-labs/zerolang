# core-wasm/strlen@0.0.0

Return the index of the first `0x00` byte in `[buf, buf + max_len)`, or `max_len` if no NUL byte appears.

- Export: `strlen` with signature `(i32 buf, i32 max_len) -> i32 len` on `wasm32-core` (`zerolang-wasm32-leaf-v1`).
- Linear memory: 1 page (min=1, max=1, unshared), zero host imports, `side_effect_class: "pure"`.
- Parity counterpart of `core/strlen@0.0.0`.
