# icmp/v6_is_ndp@0.0.0

## x86_64

Return `1` if `t` (`0..255`) is an RFC 4861 ICMPv6 Neighbor Discovery Protocol message type (`133..137`: RS, RA, NS, NA, Redirect), else `0`.

- ABI: `rdi = t` (`0..255`) -> `rax = ndp` (`0 | 1`).
- Edge cases: `132`->`0`; `133` (RS), `135` (NS), `137` (Redirect) -> `1`; `138` -> `0`.

## arm64

Return `1` if `t` (`0..255`) is an RFC 4861 ICMPv6 Neighbor Discovery Protocol message type (`133..137`: RS, RA, NS, NA, Redirect), else `0`.

- ABI: `x0 = t` (`0..255`) -> `x0 = ndp` (`0 | 1`).
- Edge cases: `132`->`0`; `133` (RS), `135` (NS), `137` (Redirect) -> `1`; `138` -> `0`.

## wasm32

Return `1` if `133 <= t <= 137`, else `0`.

- ABI: `(t: i32) -> ndp: i32`.
