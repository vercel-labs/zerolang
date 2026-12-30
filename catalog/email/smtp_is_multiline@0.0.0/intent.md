# email/smtp_is_multiline@0.0.0

Return `1` if `[line, line + len)` begins with an RFC 5321 §4.2 multiline SMTP reply continuation (`len >= 4`, 3-digit reply code `200..599`, and `line[3] == '-'`), else `0`.

Pure, straight-line, zero stack bytes, verified and formally proved on `x86_64`, `arm64`, and `wasm32`.
