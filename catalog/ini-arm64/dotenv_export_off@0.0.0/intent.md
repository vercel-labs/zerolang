# ini-arm64/dotenv_export_off@0.0.0

Skip leading SP/HTAB and an optional `.env` `"export"` keyword (when followed by one or more SP/HTAB bytes and a non-empty key) in `[line, line + len)`, returning the 0-based byte offset of the key.

- ABI: `x0 = line` (readable, span `x1`), `x1 = len` -> `x0 = key_off` (`0..len`).
- Edge cases: `"  export  FOO=1"` -> `10`; `"export\tBAR=2"` -> `7`; `"  FOO=1"` -> `2`; `"export_var=1"` -> `0`; `"  export  "` -> `2`; `""` -> `0`.
