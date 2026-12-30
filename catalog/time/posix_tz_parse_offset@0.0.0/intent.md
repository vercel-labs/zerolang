# time/posix_tz_parse_offset@0.0.0

## x86_64

Parse an IEEE Std 1003.1 / RFC 8536 §3.3.1 POSIX TZ offset `[+|-]hh[:mm[:ss]]` at the start of `[buf, buf + len)`. Hours accept 1 to 3 ASCII digits (`0..167` per TZif v3); optional `:mm` and `:ss` each accept 1 to 2 ASCII digits (`0..59`). Follows the POSIX sign convention where positive POSIX hours are west of UTC (negative UTC offset) and negative POSIX hours are east of UTC (positive UTC offset, e.g., `"5"` -> `-18000`, `"-5:30"` -> `+19800`). Writes the signed 32-bit UTC offset in seconds (LE) to `out_off` and returns the number of bytes consumed (`1..len`), or `-1` on invalid syntax or out-of-range values (leaving `out_off` untouched).

- ABI: `rdi = buf` (read, span `rsi`), `rsi = len`, `rdx = out_off` (write, 4 bytes, align 4) -> `rax = consumed` (`-1` or `1..len`).

## arm64

Parse a POSIX TZ offset `[+|-]hh[:mm[:ss]]` into signed UTC offset seconds at `out_off`.

- ABI: `x0 = buf` (read, span `x1`), `x1 = len`, `x2 = out_off` (write, 4 bytes, align 4) -> `x0 = consumed`.

## wasm32

Parse a POSIX TZ offset `[+|-]hh[:mm[:ss]]` into signed UTC offset seconds at `out_off`.

- ABI: `(buf: i32, len: i32, out_off: i32) -> consumed: i32`.
