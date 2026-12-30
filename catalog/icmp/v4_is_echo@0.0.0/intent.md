# icmp/v4_is_echo@0.0.0

## x86_64

Return `1` if `len >= 8`, `buf[1] == 0` (code 0), and `buf[0]` is `0` (ICMPv4 Echo Reply) or `8` (ICMPv4 Echo Request), else `0`.

- ABI: `rdi = buf` (readable, span `rsi`), `rsi = len` -> `rax = valid` (`0 | 1`).
- Edge cases: `<8` bytes -> `0`; `08 00 ...` and `00 00 ...` -> `1`; non-zero code (`08 01 ...`) or type `3` -> `0`.

## arm64

Return `1` if `len >= 8`, `buf[1] == 0` (code 0), and `buf[0]` is `0` (ICMPv4 Echo Reply) or `8` (ICMPv4 Echo Request), else `0`.

- ABI: `x0 = buf` (readable, span `x1`), `x1 = len` -> `x0 = valid` (`0 | 1`).
- Edge cases: `<8` bytes -> `0`; `08 00 ...` and `00 00 ...` -> `1`; non-zero code (`08 01 ...`) or type `3` -> `0`.

## wasm32

Return `1` if `len >= 8`, `buf[1] == 0`, and `buf[0] in {0, 8}`, else `0`.

- ABI: `(buf: i32, len: i32) -> valid: i32`.
