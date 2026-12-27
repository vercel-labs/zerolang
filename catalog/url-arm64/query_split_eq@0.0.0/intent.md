# url-arm64/query_split_eq@0.0.0

Find the 0-based byte offset of the first `'='` (`0x3D`) in `[buf, buf + len)` before any `'&'` (`0x26`), `'#'` (`0x23`), or EOF.

- Returns offset (`0..len-1`) when `'='` is present within the current query parameter, or `-1` if no `'='` appears before the pair boundary.
- Pure, bounded loop (`<= len` iterations), zero stack bytes, zero callee-saved registers modified.
