# core-wasm/adler32@0.0.0

Computes the RFC 1950 Adler-32 checksum (modulus `65521`) over `[buf, buf + len)` starting from `seed`, reducing both initial seed halves modulo `65521` on non-empty input.

- Export: `adler32` with signature `(i32 buf, i32 len, i32 seed) -> i32 adler` on `wasm32-core` (`zerolang-wasm32-leaf-v1`).
- Bounds: Accepts `[buf, buf + len)` per `entry_preconditions` (`max_len: 4096`). Returns `seed` unchanged on `len == 0`.
- Linear memory: 1 page (min=1, max=1, unshared), zero host imports, `side_effect_class: "pure"`.
- Parity counterpart of `core/adler32@0.0.0`.
