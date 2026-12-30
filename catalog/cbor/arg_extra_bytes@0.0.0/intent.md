# cbor/arg_extra_bytes@0.0.0

## x86_64

Return the number of RFC 8949 §3 argument bytes following initial byte `ib` (`0`, `1`, `2`, `4`, or `8`), or `-1` if ill-formed (reserved `ai` `28..30`, or `ai == 31` on major types `0`, `1`, or `6`).

- ABI: `rdi = ib` (`0..255`) -> `rax = extra` (`-1`, `0`, `1`, `2`, `4`, `8`).
- Edge cases: `0x17`->`0`, `0x18`->`1`, `0x19`->`2`, `0x1a`->`4`, `0x1b`->`8`, `0x9f` (indef array)->`0`, `0xff` (break)->`0`, `0x1c`->`-1`, `0x1f` (indef uint)->`-1`, `0xdf` (indef tag)->`-1`.

## arm64

Return the number of RFC 8949 §3 argument bytes following initial byte `ib` (`0`, `1`, `2`, `4`, or `8`), or `-1` if ill-formed (reserved `ai` `28..30`, or `ai == 31` on major types `0`, `1`, or `6`).

- ABI: `x0 = ib` (`0..255`) -> `x0 = extra` (`-1`, `0`, `1`, `2`, `4`, `8`).
- Edge cases: `0x17`->`0`, `0x18`->`1`, `0x19`->`2`, `0x1a`->`4`, `0x1b`->`8`, `0x9f` (indef array)->`0`, `0xff` (break)->`0`, `0x1c`->`-1`, `0x1f` (indef uint)->`-1`, `0xdf` (indef tag)->`-1`.

## wasm32

Return CBOR argument byte width (`0`, `1`, `2`, `4`, `8`) following initial byte `ib`, or `-1` if ill-formed.

- ABI: `(ib: i32) -> extra: i32`.
