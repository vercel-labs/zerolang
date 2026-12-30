# url/has_authority_prefix@0.0.0

Return `1` if `[buf, buf + len)` begins with the RFC 3986 §3 authority prefix `"//"` (`len >= 2 && buf[0] == '/' && buf[1] == '/'`), else `0`.

- Pure, straight-line, zero stack bytes, verified and formally proved on `x86_64`, `arm64`, and `wasm32`.
