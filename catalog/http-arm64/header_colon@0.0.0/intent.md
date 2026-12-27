# http-arm64/header_colon@0.0.0

Scan an RFC 9112 §5 / RFC 9110 §5.1 HTTP header line in `[buf, buf + len)` for a valid `field-name` (`1*tchar`, no whitespace) immediately followed by `':'` (`0x3A`).

- Returns the 0-based byte offset of `':'` (`1..len-1`), or `-1` if empty, missing `':'`, or containing any non-`tchar` byte before `':'`.
- Pure, bounded loop (`<= len` iterations), zero stack bytes, zero callee-saved registers modified.
