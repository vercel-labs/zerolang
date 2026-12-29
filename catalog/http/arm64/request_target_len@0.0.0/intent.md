# http-arm64/request_target_len@0.0.0

Scan an RFC 9112 §3.2 HTTP request-target (`1*VCHAR`, bytes `0x21..0x7E`) terminated by ASCII space (`0x20`) at the start of `[buf, buf + len)`.

- Returns the byte length of the request-target (`1..len-1`), or `-1` if empty, missing terminating space, or containing control/DEL/non-ASCII bytes.
- Pure, bounded loop (`<= len` iterations), zero stack bytes, zero callee-saved registers modified.
