# html/escape_text@0.0.0

Context-safe HTML5 text and attribute auto-escaper over `[src, src + src_len)` into disjoint writable output buffer `[dst, dst + buf_len)` (shared-buffer 4-argument ABI `(dst, src, buf_len, src_len)`):

- Escapes `"` -> `&quot;`, `&` -> `&amp;`, `'` -> `&#39;`, `<` -> `&lt;`, `>` -> `&gt;`, copying all other bytes verbatim.
- Returns total bytes written (`0..buf_len`), or `-1` if `src_len > buf_len` or output overflows `buf_len`.

Single-store bounded loop (`<= buf_len` iterations), zero stack bytes, verified and formally proved (`frame_outside(dst, 0, buf_len)` and return bounds `-1` or `0..buf_len`) on `x86_64`, `arm64`, and `wasm32`.
