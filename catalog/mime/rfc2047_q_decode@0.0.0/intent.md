# mime/rfc2047_q_decode@0.0.0

Decode an RFC 2047 §4.2 Q-encoding encoded-word payload `[src, src + len)` into disjoint writable output buffer `[dst, dst + len)`.

- Maps `'_'` (`0x5F`) to ASCII space `' '` (`0x20`).
- Decodes case-insensitive hex escapes `=XX` (`0-9`, `A-F`, `a-f`) to a single byte.
- Copies all other bytes verbatim.
- Fails closed returning `-1` on any truncated `'='` sequence or non-hex escape digit.
- Single-pass zero-lookahead state machine, verified and formally proved on `x86_64`, `arm64`, and `wasm32`.
