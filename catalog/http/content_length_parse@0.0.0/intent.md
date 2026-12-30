# http/content_length_parse@0.0.0

Strictly parse an RFC 9110 §8.6 `Content-Length` field value (`1*DIGIT`, up to 15 decimal digits) spanning `[buf, buf + len)`.

- Rejects empty input, leading/trailing whitespace, signs (`+`/`-`), non-digit bytes, and values exceeding 15 digits (`> 999999999999999`).
- Returns the parsed unsigned length (`0..999999999999999`) or `-1` on invalid input.
- Pure read-only, single bounded loop (`<= len` iterations), zero stack bytes.
