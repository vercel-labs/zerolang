# json/parse_i64@0.0.0

Parse a strict RFC 8259 signed 64-bit JSON integer (`-?(0|[1-9][0-9]*)`) at the start of `[buf, buf + len)` followed by end-of-input or a valid JSON delimiter (`0x20`, `0x09`, `0x0A`, `0x0D`, `,`, `}`, `]`, `:`), writing the 8-byte little-endian two's-complement result to `out_val`.

- Rejects leading zeros (`00`, `01`, `-01`), leading `+`, fractional/exponent suffixes, non-delimiter trailing bytes, and signed 64-bit overflow outside `[-9223372036854775808, 9223372036854775807]`.
- Returns the byte offset immediately after the integer (`1..len`) on success, or `-1` on error (leaving `out_val` unchanged).
- Bounded loop (`<= len` iterations), zero stack bytes, writes only to `out_val`.
