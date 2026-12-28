# resp-arm64/is_aggregate@0.0.0

Return `1` if byte `b` (`0..255`) introduces a length-prefixed RESP2/RESP3 aggregate or blob type (`'$'`, `'*'`, `'%'`, `'~'`, `'!'`, `'='`, `'>'`), else `0`.

- ABI: `x0 = b` (`0..255`) -> `x0 = is_agg` (`0 | 1`).
- Edge cases: `'$'`, `'*'`, `'%'`, `'~'`, `'!'`, `'='`, `'>'` -> `1`; `'+'`, `'-'`, `':'`, `'_'`, `'#'`, `'a'` -> `0`.
