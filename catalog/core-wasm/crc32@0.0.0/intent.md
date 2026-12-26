# core-wasm/crc32@0.0.0

Computes the IEEE 802.3 CRC-32 checksum (reversed polynomial `0xedb88320`) over `[buf, buf + len)` starting from `seed`.

- Export: `crc32` with signature `(i32 buf, i32 len, i32 seed) -> i32 crc` on `wasm32-core` (`zerolang-wasm32-leaf-v1`).
- Bounds: Accepts `[buf, buf + len)` per `entry_preconditions` (`max_len: 4096`).
- Linear memory: 1 page (min=1, max=1, unshared), zero host imports, `side_effect_class: "pure"`.
- Parity counterpart of `core/crc32@0.0.0`.
