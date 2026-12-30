# icmp/v4_type_kind@0.0.0

## x86_64

Classify common RFC 792 ICMPv4 message types (`0..255`): `1`=Echo Reply (`0`), `2`=Destination Unreachable (`3`), `3`=Redirect (`5`), `4`=Echo Request (`8`), `5`=Time Exceeded (`11`), `6`=Parameter Problem (`12`), else `0`.

- ABI: `rdi = t` (`0..255`) -> `rax = kind` (`0..6`).
- Edge cases: `0`->`1`; `3`->`2`; `5`->`3`; `8`->`4`; `11`->`5`; `12`->`6`; `13`->`0`.

## arm64

Classify common RFC 792 ICMPv4 message types (`0..255`): `1`=Echo Reply (`0`), `2`=Destination Unreachable (`3`), `3`=Redirect (`5`), `4`=Echo Request (`8`), `5`=Time Exceeded (`11`), `6`=Parameter Problem (`12`), else `0`.

- ABI: `x0 = t` (`0..255`) -> `x0 = kind` (`0..6`).
- Edge cases: `0`->`1`; `3`->`2`; `5`->`3`; `8`->`4`; `11`->`5`; `12`->`6`; `13`->`0`.

## wasm32

Classify RFC 792 ICMPv4 message type (`0->1, 3->2, 5->3, 8->4, 11->5, 12->6, else 0`).

- ABI: `(t: i32) -> kind: i32`.
