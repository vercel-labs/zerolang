# cbor/addl_info@0.0.0

## x86_64

Extract the 5-bit RFC 8949 §3 CBOR additional information (`ib & 0x1f`, `0..31`) from initial byte `ib` (`0..255`).

- ABI: `rdi = ib` (`0..255`) -> `rax = ai` (`0..31`).
- Edge cases: `0x00` -> `0`; `0x17` -> `23`; `0x18` -> `24`; `0xf5` (true) -> `21`; `0xff` (break) -> `31`.

## arm64

Extract the 5-bit RFC 8949 §3 CBOR additional information (`ib & 0x1f`, `0..31`) from initial byte `ib` (`0..255`).

- ABI: `x0 = ib` (`0..255`) -> `x0 = ai` (`0..31`).
- Edge cases: `0x00` -> `0`; `0x17` -> `23`; `0x18` -> `24`; `0xf5` (true) -> `21`; `0xff` (break) -> `31`.

## wasm32

Extract 5-bit CBOR additional info (`ib & 0x1f`).

- ABI: `(ib: i32) -> ai: i32`.
