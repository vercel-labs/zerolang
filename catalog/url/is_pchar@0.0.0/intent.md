# url/is_pchar@0.0.0

Return `1` if byte `ch` (`0..255`) is an unencoded RFC 3986 §3.3 `pchar` byte (`unreserved / sub-delims / ":" / "@"`), else `0`.

- Unencoded `pchar` set: `A-Z`, `a-z`, `0-9`, `-`, `.`, `_`, `~`, `!`, `$`, `&`, `'`, `(`, `)`, `*`, `+`, `,`, `;`, `=`, `:`, `@` (79 bytes total; `%` starts a 3-byte `pct-encoded` sequence and returns `0`).
- Pure, straight-line, zero stack bytes, verified and formally proved on `x86_64`, `arm64`, and `wasm32`.
