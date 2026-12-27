# xml-arm64/cdata_end_off@0.0.0

Return the 0-based byte offset of the first `"]]>"` XML CDATA closing delimiter in `[buf, buf + len)`, or `-1` if absent.

- ABI: `x0 = buf` (readable, span `x1`), `x1 = len` -> `x0 = end_off` (`-1` or `0..len-3`).
- Edge cases: `""` -> `-1`; `"]]>"` -> `0`; `"hello]]>world"` -> `5`; `"]]]>"` -> `1`; `"a]>b]]c"` -> `-1`.
