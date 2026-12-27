# yaml-arm64/mapping_colon_off@0.0.0

Return the 0-based byte offset of the first unquoted YAML 1.2 §8.2.2 block mapping `':'` separator (followed by EOF, SP, HTAB, CR, or LF, ignoring `':'` inside `'...'` or `"..."` quoted spans), or `-1` if none.

- ABI: `x0 = line` (readable, span `x1`), `x1 = len` -> `x0 = colon_off` (`-1` or `0..len-1`).
- Edge cases: `"key: val"` -> `3`; `"key:"` -> `3`; `"url: http://a:80"` -> `3`; `"'a: b': 1"` -> `6`; `"\"a\\\": b\": 1"` -> `9`; `"http://a:80"`, `"a:b"` -> `-1`.
