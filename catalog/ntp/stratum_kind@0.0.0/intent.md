# ntp/stratum_kind@0.0.0

## x86_64

Classify an 8-bit RFC 5905 §7.3 NTP Stratum: `1`=KoD/unspecified (`0`), `2`=primary (`1`), `3`=secondary (`2..15`), `4`=unsynchronized (`16`), `0`=reserved (`17..255`).

- ABI: `rdi = s` (`0..255`) -> `rax = kind` (`0..4`).
- Edge cases: `0`->`1`; `1`->`2`; `2`, `15`->`3`; `16`->`4`; `17`, `255`->`0`.

## arm64

Classify an 8-bit RFC 5905 §7.3 NTP Stratum: `1`=KoD/unspecified (`0`), `2`=primary (`1`), `3`=secondary (`2..15`), `4`=unsynchronized (`16`), `0`=reserved (`17..255`).

- ABI: `x0 = s` (`0..255`) -> `x0 = kind` (`0..4`).
- Edge cases: `0`->`1`; `1`->`2`; `2`, `15`->`3`; `16`->`4`; `17`, `255`->`0`.

## wasm32

Classify RFC 5905 §7.3 NTP Stratum (`0->1, 1->2, 2..15->3, 16->4, else 0`).

- ABI: `(s: i32) -> kind: i32`.
