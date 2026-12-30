# mime/multipart_delim_kind@0.0.0

Classify an RFC 2046 §5.1.1 multipart boundary delimiter line `[buf, buf + len)`:

- Returns `0` if `len < 3` or does not begin with `"--"`.
- Returns `2` if `len >= 5`, begins with `"--"`, and ends with `"--"` (close-delimiter).
- Returns `1` otherwise (part delimiter `"--<boundary>"`).

Pure, straight-line, zero stack bytes, verified and formally proved on `x86_64`, `arm64`, and `wasm32`.
