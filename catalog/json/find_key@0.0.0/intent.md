# json/find_key@0.0.0

Locate the 0-based byte offset of the value associated with top-level key `[key, key + key_len)` (`key_len <= 64`) in an RFC 8259 JSON object starting at `[buf, buf + len)` (after optional leading whitespace), decoding RFC 8259 single-character key escapes (`\"`, `\\`, `\/`, `\b`, `\f`, `\n`, `\r`, `\t`) and skipping preceding values up to 64 nesting levels.

- Returns the byte offset (`1..len-1`) of the first byte of the matched key's value on success, or `-1` if the key is not found, `key_len > 64`, the input is not a valid JSON object, a preceding member has a syntax error, or nesting depth exceeds 64.
- Pure, single bounded loop (`<= len` iterations), zero stack bytes.
