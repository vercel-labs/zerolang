# bgp/socks5_atyp_kind@0.0.0

Classify RFC 1928 SOCKS5 address type byte.

Classifies RFC 1928 §5 SOCKS5 ATYP byte: `1`=IPv4 (`0x01`), `2`=DomainName (`0x03`), `3`=IPv6 (`0x04`), else `0`.

## wasm32

Classify SOCKS5 ATYP byte (`1->1, 3->2, 4->3, else 0`).

- ABI: `(atyp: i32) -> result: i32`.
