# icmp/v4_unreach_code_valid@0.0.0

## x86_64

Return `1` if `code` is a defined RFC 792/1812 ICMPv4 Destination Unreachable code (`0..15`), else `0`.

- ABI: `rdi = code` (`0..255`) -> `rax = valid` (`0 | 1`).

## arm64

- ABI: `x0 = code` -> `x0 = valid`.

## wasm32

- ABI: `(code: i32) -> valid: i32`.
