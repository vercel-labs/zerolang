# icmp/v6_is_echo@0.0.0

## x86_64

Return `1` if `len >= 8`, `buf[1] == 0`, and `buf[0]` is RFC 4443 ICMPv6 Echo Request (`128`) or Echo Reply (`129`), else `0`.

- ABI: `rdi = buf`, `rsi = len` -> `rax = valid` (`0 | 1`).

## arm64

- ABI: `x0 = buf`, `x1 = len` -> `x0 = valid`.

## wasm32

- ABI: `(buf: i32, len: i32) -> valid: i32`.
