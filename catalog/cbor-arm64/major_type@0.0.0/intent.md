# cbor-arm64/major_type@0.0.0

Extract the 3-bit RFC 8949 §3 CBOR major type (`ib >> 5`, `0..7`) from initial byte `ib` (`0..255`).

- ABI: `x0 = ib` (`0..255`) -> `x0 = mt` (`0..7`).
- Edge cases: `0x00` (uint) -> `0`; `0x20` (nint) -> `1`; `0x40` (bstr) -> `2`; `0x60` (tstr) -> `3`; `0x80` (array) -> `4`; `0xa0` (map) -> `5`; `0xc0` (tag) -> `6`; `0xff` (break) -> `7`.
