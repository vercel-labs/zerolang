# gql/block_string_end_off@0.0.0

Scan a GraphQL §2.9.4 triple-quoted `BlockString` starting with `"""` at `buf[0..2]` in `[buf, buf + len)`:

- Honors escaped `\"""` sequences without terminating the block string.
- Returns the byte offset immediately after the closing `"""` (`6..len`), or `-1` if missing/unterminated.

Pure, zero-lookahead 6-state DFA (`<= len` iterations), zero stack bytes, verified and formally proved on `x86_64`, `arm64`, and `wasm32`.
