# pem/decoded_len@0.0.0

Compute the exact decoded byte length of an RFC 7468 §2 PEM Base64 body `[buf, buf + len)` (ignoring ASCII whitespace `SP`/`HT`/`LF`/`CR`):

- Validates every non-whitespace byte is in `[A-Za-z0-9+/=]`, at most two trailing `'='` padding characters appear with no data characters after `'='`, and the total non-whitespace character count `n` is a multiple of 4.
- Returns `(n / 4) * 3 - pad` (`0..len`), or `-1` on invalid input.

Pure, bounded loop (`<= len` iterations), zero stack bytes, verified and formally proved on `x86_64`, `arm64`, and `wasm32`.
