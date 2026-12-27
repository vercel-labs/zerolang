# net-wasm/ipv4_parse@0.0.0

Parse a strict dotted-quad IPv4 address (`A.B.C.D`, no leading zeros) in `[buf, buf + len)` into a non-negative `i64` big-endian 32-bit value (`0..0xffffffff`) or `-1`.

- Export: `ipv4_parse` with signature `(i32 buf, i32 len) -> i64 ipv4_be32` on `wasm32-core` (`zerolang-wasm32-leaf-v1`).
- Bounds: Accepts `[buf, buf + len)` per `entry_preconditions` (`max_len: 4096`).
- Linear memory: 1 page (min=1, max=1, unshared), zero host imports, `side_effect_class: "pure"`.
- Parity counterpart of `net/ipv4_parse@0.0.0`.
