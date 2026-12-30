# ntp/is_valid_client_req@0.0.0

## x86_64

Return `1` if `len >= 48` and `buf[0]` indicates an RFC 5905 NTPv3/NTPv4 client request (`version` in `3..4`, `mode == 3`), else `0`.

- ABI: `rdi = buf` (readable, span `rsi`), `rsi = len` -> `rax = valid` (`0 | 1`).
- Edge cases: `len=47`->`0`; `0x1b` (v3 client, 48B)->`1`; `0xe3` (LI=3 v4 client, 48B)->`1`; `0x24` (server mode)->`0`; `0x13` (v2)->`0`.

## arm64

Return `1` if `len >= 48` and `buf[0]` indicates an RFC 5905 NTPv3/NTPv4 client request (`version` in `3..4`, `mode == 3`), else `0`.

- ABI: `x0 = buf` (readable, span `x1`), `x1 = len` -> `x0 = valid` (`0 | 1`).
- Edge cases: `len=47`->`0`; `0x1b` (v3 client, 48B)->`1`; `0xe3` (LI=3 v4 client, 48B)->`1`; `0x24` (server mode)->`0`; `0x13` (v2)->`0`.

## wasm32

Check `len >= 48` and NTPv3/v4 client request.

- ABI: `(buf: i32, len: i32) -> valid: i32`.
