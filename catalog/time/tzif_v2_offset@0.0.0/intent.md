# time/tzif_v2_offset@0.0.0

## x86_64

Given a TZif v2 or v3 binary buffer `[buf, buf + len)`, validate the v1 header, compute the exact byte offset of the v2/v3 header (`44 + timecnt * 5 + typecnt * 6 + charcnt + leapcnt * 8 + isstdcnt + isutcnt`), verify that the v2/v3 header fits within `len` and carries matching `"TZif"` magic and version byte (`'2'` or `'3'`), and return its byte offset (`44..len-44`), or `-1` on invalid/v1-only/truncated input.

- ABI: `rdi = buf` (read, span `rsi`), `rsi = len` -> `rax = v2_off` (`-1` or `44..len-44`).

## arm64

Locate and validate the v2/v3 header offset in an RFC 8536 TZif buffer.

- ABI: `x0 = buf` (read, span `x1`), `x1 = len` -> `x0 = v2_off`.

## wasm32

Locate and validate the v2/v3 header offset in an RFC 8536 TZif buffer.

- ABI: `(buf: i32, len: i32) -> v2_off: i32`.
