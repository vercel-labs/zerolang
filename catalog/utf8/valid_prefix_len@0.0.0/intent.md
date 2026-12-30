# utf8/valid_prefix_len@0.0.0

Return the exact byte length (`0..len`) of the longest valid RFC 3629 UTF-8 prefix of `[buf, buf + len)`.

- Stops before any invalid byte, overlong encoding, UTF-16 surrogate (`U+D800..U+DFFF`), codepoint `> U+10FFFF`, or truncated multi-byte sequence at EOF.
- Useful for streaming chunk-boundary UTF-8 decoding and exact error-offset reporting.
- Pure read-only, single bounded loop (`<= len` iterations), zero stack bytes.
