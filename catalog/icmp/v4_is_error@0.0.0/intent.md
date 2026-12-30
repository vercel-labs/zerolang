# icmp/v4_is_error@0.0.0

## x86_64

Return `1` if `t` (`0..255`) is an RFC 792/1812 ICMPv4 error message type (`3`=Dest Unreachable, `4`=Source Quench, `5`=Redirect, `11`=Time Exceeded, `12`=Parameter Problem), else `0`.

- ABI: `rdi = t` (`0..255`) -> `rax = is_err` (`0 | 1`).
- Edge cases: `0`, `8` (Echo) -> `0`; `3`, `4`, `5`, `11`, `12` -> `1`; `13` -> `0`.

## arm64

Return `1` if `t` (`0..255`) is an RFC 792/1812 ICMPv4 error message type (`3`=Dest Unreachable, `4`=Source Quench, `5`=Redirect, `11`=Time Exceeded, `12`=Parameter Problem), else `0`.

- ABI: `x0 = t` (`0..255`) -> `x0 = is_err` (`0 | 1`).
- Edge cases: `0`, `8` (Echo) -> `0`; `3`, `4`, `5`, `11`, `12` -> `1`; `13` -> `0`.

## wasm32

Return `1` if `t in {3, 4, 5, 11, 12}`, else `0`.

- ABI: `(t: i32) -> is_err: i32`.
