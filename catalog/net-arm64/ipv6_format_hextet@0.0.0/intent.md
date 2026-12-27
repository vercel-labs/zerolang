# net-arm64/ipv6_format_hextet@0.0.0

Format a 16-bit IPv6 group (`0..65535`) as RFC 5952 §4.1/§4.3 canonical minimal lowercase ASCII hex (no leading zeros; `"0"` for zero) into a caller-owned writable buffer of at least 4 bytes.

- Returns exact byte count written (`1..4`).
- Bounded loop (4 nibbles), zero stack bytes, zero callee-saved registers modified.
