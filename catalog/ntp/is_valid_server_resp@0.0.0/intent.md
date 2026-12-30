# ntp/is_valid_server_resp@0.0.0

## x86_64

Return `1` if `len >= 48` and `buf` is a synchronized RFC 5905 NTPv3/NTPv4 server response (`leap != 3`, `version` in `3..4`, `mode == 4`, `stratum` in `1..15`), else `0`.

- ABI: `rdi = buf` (readable, span `rsi`), `rsi = len` -> `rax = valid` (`0 | 1`).
- Edge cases: `len=47`->`0`; `0x24, stratum=2`->`1`; `0x1c, stratum=1`->`1`; `LI=3` (`0xe4`), `stratum=0` (KoD), `stratum=16` (unsync), client mode -> `0`.

## arm64

Return `1` if `len >= 48` and `buf` is a synchronized RFC 5905 NTPv3/NTPv4 server response (`leap != 3`, `version` in `3..4`, `mode == 4`, `stratum` in `1..15`), else `0`.

- ABI: `x0 = buf` (readable, span `x1`), `x1 = len` -> `x0 = valid` (`0 | 1`).
- Edge cases: `len=47`->`0`; `0x24, stratum=2`->`1`; `0x1c, stratum=1`->`1`; `LI=3` (`0xe4`), `stratum=0` (KoD), `stratum=16` (unsync), client mode -> `0`.

## wasm32

Check `len >= 48` and synchronized NTPv3/v4 server response.

- ABI: `(buf: i32, len: i32) -> valid: i32`.
