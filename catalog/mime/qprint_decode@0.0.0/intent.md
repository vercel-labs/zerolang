# mime/qprint_decode@0.0.0

Decode RFC 2045 §6.7 Quoted-Printable bytes `[src, src + len)` into disjoint writable output buffer `[dst, dst + len)`.

- Copies literal bytes verbatim.
- Decodes case-insensitive hex escapes `=XX` (`0-9`, `A-F`, `a-f`) to a single byte.
- Strips soft line breaks (`=\r\n` and `=\n`).
- Fails closed returning `-1` on any truncated `'='` sequence or malformed escape.
- Single-pass zero-lookahead state machine, verified and formally proved on `x86_64`, `arm64`, and `wasm32`.
