# json/parse_bool@0.0.0

Parse an RFC 8259 JSON boolean literal (`true` or `false`) at the start of `[buf, buf + len)` followed by end-of-input or a valid JSON delimiter (`0x20`, `0x09`, `0x0A`, `0x0D`, `,`, `}`, `]`, `:`), writing `1` (`true`) or `0` (`false`) to `out_val`.

- Returns the byte offset immediately after the literal (`4` or `5`) on success, or `-1` on mismatch (leaving `out_val` unchanged).
- Straight-line, zero stack bytes, writes only to `out_val`.
