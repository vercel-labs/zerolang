# net/ipv4_parse@0.0.0

## x86_64

Parse a strict dotted-quad IPv4 address (`A.B.C.D`, each octet `0..255` with no leading zeros and no trailing bytes) in `[buf, buf + len)`. Returns the big-endian 32-bit address `(A<<24)|(B<<16)|(C<<8)|D` in `rax`, or `-1` if invalid.

## arm64

Parse a strict dotted-quad IPv4 address (`A.B.C.D`, each octet `0..255` with no leading zeros and no trailing bytes) in `[buf, buf + len)`. Returns the big-endian 32-bit address `(A<<24)|(B<<16)|(C<<8)|D` in `x0`, or `-1` if invalid.

- ABI: AAPCS64 `zerolang-leaf-arm64-v1` (`x0` = `buf`, `x1` = `len` -> `x0` = `ipv4_be32`).
- Clobbers `x0..x7` and flags; preserves `x8..x30` and `sp`.
- Code size: 184 bytes.
- Parity counterpart of `net/ipv4_parse@0.0.0`.

## wasm32

Parse a strict dotted-quad IPv4 address (`A.B.C.D`, no leading zeros) in `[buf, buf + len)` into a non-negative `i64` big-endian 32-bit value (`0..0xffffffff`) or `-1`.

- Export: `ipv4_parse` with signature `(i32 buf, i32 len) -> i64 ipv4_be32` on `wasm32-core` (`zerolang-wasm32-leaf-v1`).
- Bounds: Accepts `[buf, buf + len)` per `entry_preconditions` (`max_len: 4096`).
- Linear memory: 1 page (min=1, max=1, unshared), zero host imports, `side_effect_class: "pure"`.
- Parity counterpart of `net/ipv4_parse@0.0.0`.
