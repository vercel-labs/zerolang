# http-arm64/version_parse@0.0.0

Parse an RFC 9112 §2.3 `HTTP-version` prefix (`"HTTP/" DIGIT "." DIGIT`, exact 8 bytes) at the start of `[buf, buf + len)`.

- Returns packed `(major << 8) | minor` (`0..2313`, e.g. `HTTP/1.1` -> `257`, `HTTP/1.0` -> `256`), or `-1` if `len < 8` or syntax does not match.
- Pure, straight-line, zero stack bytes, zero callee-saved registers modified.
