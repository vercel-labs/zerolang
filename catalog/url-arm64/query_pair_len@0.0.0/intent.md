# url-arm64/query_pair_len@0.0.0

Scan `[buf, buf + len)` and return the byte length (`0..len`) of the next query parameter (`key=value` or bare `key`) up to `'&'` (`0x26`), `'#'` (`0x23`), or EOF.

- Returns `0` when empty or starting with `'&'` or `'#'`.
- Pure, bounded loop (`<= len` iterations), zero stack bytes, zero callee-saved registers modified.
