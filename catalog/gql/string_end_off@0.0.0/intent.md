# gql/string_end_off@0.0.0

Scan a GraphQL §2.9.4 single-line double-quoted `StringValue` starting at `buf[0] == '"'` in `[buf, buf + len)`:

- Rejects `len < 2`, `buf[0] != '"'`, block-string prefix `"""`, unescaped/escaped `LF` (`0x0a`) or `CR` (`0x0d`), and unterminated strings.
- Handles `\"` and `\\` backslash escapes and returns the 0-based byte offset of the closing `'"'` (`1..len-1`), or `-1`.

Pure, bounded loop (`<= len` iterations), zero stack bytes, verified and formally proved on `x86_64`, `arm64`, and `wasm32`.
