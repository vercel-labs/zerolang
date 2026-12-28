# url-arm64/userinfo_end_off@0.0.0

Given a URI authority slice `[auth, auth + len)` (immediately after `"//"`), return the byte offset of the last `'@'` separating userinfo from host before `'/'`, `'?'`, `'#'`, or EOF (matching RFC 3986 §3.2.1 and WHATWG URL), or `-1` if absent.

- ABI: `x0 = auth` (readable, span `x1`), `x1 = len` -> `x0 = at_off` (`-1` or `0..len-1`).
- Edge cases: `"user:pass@host/path"` -> `9`; `"a@b@host/x"` -> `3`; `"host/@inpath"` -> `-1`; `"host?a@b"` -> `-1`; `"@host"` -> `0`; `""` -> `-1`.
