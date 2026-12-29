# md-arm64/autolink_end_off@0.0.0

Starting at `buf[0] == '<'`, validate a CommonMark §6.5 URI autolink (`<scheme:uri>` with `2..32` char scheme `[A-Za-z][A-Za-z0-9+.-]*` and URI free of ASCII controls, SP, `'<'`, `'>'`) and return the byte offset of closing `'>'`, or `-1`.

- ABI: `x0 = buf` (readable, span `x1`), `x1 = len` -> `x0 = close_off` (`-1` or `4..len-1`).
- Edge cases: `"<https://a.b/c>"` -> `14`; `"<mailto:a@b>"` -> `11`; `"<ab:>"` -> `4`; `"<a:b>"` (1-char scheme) -> `-1`; 33-char scheme -> `-1`; `"<http://a b>"` (space) -> `-1`; `"<http://a<b"` -> `-1`.
