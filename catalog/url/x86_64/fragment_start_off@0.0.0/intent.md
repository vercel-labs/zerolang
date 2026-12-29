# url/fragment_start_off@0.0.0

Return the 0-based byte offset of the first `'#'` starting the RFC 3986 §3.5 fragment component in `[uri, uri + len)`, or `-1` if absent.

- ABI: `rdi = uri` (readable, span `rsi`), `rsi = len` -> `rax = hash_off` (`-1` or `0..len-1`).
- Edge cases: `""` -> `-1`; `"#top"` -> `0`; `"https://a/b?q=1#sec"` -> `15`; `"a#b#c"` -> `1`; `"https://a/b"` -> `-1`.
