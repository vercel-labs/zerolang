# cbor/is_break@0.0.0

## x86_64

Return `1` if initial byte `ib` (`0..255`) is the RFC 8949 §3.2.1 CBOR break stop code (`0xff`), else `0`.

- ABI: `rdi = ib` (`0..255`) -> `rax = is_brk` (`0 | 1`).
- Edge cases: `0xff` -> `1`; `0xfe`, `0xbf`, `0x00` -> `0`.

## arm64

Return `1` if initial byte `ib` (`0..255`) is the RFC 8949 §3.2.1 CBOR break stop code (`0xff`), else `0`.

- ABI: `x0 = ib` (`0..255`) -> `x0 = is_brk` (`0 | 1`).
- Edge cases: `0xff` -> `1`; `0xfe`, `0xbf`, `0x00` -> `0`.

## wasm32

Return `1` if `ib == 0xff`, else `0`.

- ABI: `(ib: i32) -> is_brk: i32`.
