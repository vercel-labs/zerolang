# http-arm64/skip_ows@0.0.0

Scan `[buf, buf + len)` and return the length of the leading run of RFC 9110 §5.6.3 Optional Whitespace (`OWS = *( SP / HTAB )`, bytes `0x20` and `0x09` only).

- Stops before CR (`0x0D`), LF (`0x0A`), and all non-OWS bytes.
- Pure, bounded loop (`<= len` iterations), zero stack bytes, zero callee-saved registers modified.
