# icmp/v6_is_info@0.0.0

## x86_64

Return `1` if `t` is an RFC 4443 §2.1 ICMPv6 Informational message type (`128..255`), else `0`.

- ABI: `rdi = t` (`0..255`) -> `rax = is_info` (`0 | 1`).

## arm64

- ABI: `x0 = t` -> `x0 = is_info`.

## wasm32

- ABI: `(t: i32) -> is_info: i32`.
