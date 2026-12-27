# url-arm64/port_parse@0.0.0

Parse a strict ASCII decimal TCP/UDP port (`0..65535`, 1..5 digits) covering `[buf, buf + len)`.

- Returns integer port value (`0..65535`), or `-1` if empty, longer than 5 digits, containing non-digit bytes, or exceeding `65535`.
- Pure, bounded loop (`<= 5` iterations), zero stack bytes, zero callee-saved registers modified.
