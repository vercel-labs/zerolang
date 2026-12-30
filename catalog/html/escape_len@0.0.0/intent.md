# html/escape_len@0.0.0

Compute the exact byte length of HTML5-escaped `[buf, buf + len)`:

- `"` (`0x22`) -> 6 bytes (`&quot;`)
- `&` (`0x26`) -> 5 bytes (`&amp;`)
- `'` (`0x27`) -> 5 bytes (`&#39;`)
- `<` (`0x3c`) -> 4 bytes (`&lt;`)
- `>` (`0x3e`) -> 4 bytes (`&gt;`)
- All other bytes -> 1 byte

Pure, bounded loop (`<= len` iterations), zero stack bytes, verified and formally proved via exact fold specification on `x86_64`, `arm64`, and `wasm32`.
