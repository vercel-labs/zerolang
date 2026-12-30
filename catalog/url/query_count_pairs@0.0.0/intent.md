# url/query_count_pairs@0.0.0

Count the number of `'&'`-delimited `key=value` pairs in a URL query string `[buf, buf + len)`.

- Returns `0` when `len == 0`, otherwise `1 + count('&')`.
- Pure, bounded loop (`<= len` iterations), zero stack bytes, verified and formally proved on `x86_64`, `arm64`, and `wasm32`.
