# cbor/is_indef_start@0.0.0

## x86_64

Return `1` if initial byte `ib` (`0..255`) starts an RFC 8949 §3.2 indefinite-length CBOR item (`0x5f` bstr, `0x7f` tstr, `0x9f` array, `0xbf` map), else `0`.

- ABI: `rdi = ib` (`0..255`) -> `rax = is_indef` (`0 | 1`).
- Edge cases: `0x5f`, `0x7f`, `0x9f`, `0xbf` -> `1`; `0x1f`, `0x3f`, `0xdf`, `0xff` (break) -> `0`.

## arm64

Return `1` if initial byte `ib` (`0..255`) starts an RFC 8949 §3.2 indefinite-length CBOR item (`0x5f` bstr, `0x7f` tstr, `0x9f` array, `0xbf` map), else `0`.

- ABI: `x0 = ib` (`0..255`) -> `x0 = is_indef` (`0 | 1`).
- Edge cases: `0x5f`, `0x7f`, `0x9f`, `0xbf` -> `1`; `0x1f`, `0x3f`, `0xdf`, `0xff` (break) -> `0`.

## wasm32

Return `1` if `ib` is an indefinite-length opener (`0x5f`, `0x7f`, `0x9f`, `0xbf`), else `0`.

- ABI: `(ib: i32) -> is_indef: i32`.
