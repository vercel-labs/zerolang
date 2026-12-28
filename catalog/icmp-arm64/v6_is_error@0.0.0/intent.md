# icmp-arm64/v6_is_error@0.0.0

Return `1` if `t` (`0..255`) is an RFC 4443 §2.1 ICMPv6 Error Message (`0..127`), else `0` (Informational `128..255`).

- ABI: `x0 = t` (`0..255`) -> `x0 = is_err` (`0 | 1`).
- Edge cases: `1` (Dest Unreach), `2` (Packet Too Big), `127` -> `1`; `128` (Echo Request), `255` -> `0`.
