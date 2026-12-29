# pb/wire_fixed_size@0.0.0

## x86_64

Return the fixed payload byte width for a Protocol Buffers wire type (`0..7`): `1` (I64) -> `8`, `5` (I32) -> `4`, else `0`.

- ABI: `rdi = wire_type` (`0..7`) -> `rax = bytes` (`0 | 4 | 8`).
- Edge cases: `0` (VARINT) -> `0`; `1` (I64) -> `8`; `2` (LEN) -> `0`; `5` (I32) -> `4`; `7` -> `0`.

## arm64

Return the fixed payload byte width for a Protocol Buffers wire type (`0..7`): `1` (I64) -> `8`, `5` (I32) -> `4`, else `0`.

- ABI: `x0 = wire_type` (`0..7`) -> `x0 = bytes` (`0 | 4 | 8`).
- Edge cases: `0` (VARINT) -> `0`; `1` (I64) -> `8`; `2` (LEN) -> `0`; `5` (I32) -> `4`; `7` -> `0`.
