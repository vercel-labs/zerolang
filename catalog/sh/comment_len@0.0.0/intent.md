# sh/comment_len@0.0.0

Return the byte length (`0..len`) of a leading POSIX §2.3 `'#'` shell comment in `[buf, buf + len)` up to (excluding) the first LF (`0x0a`), or `0` if empty or not starting with `'#'`.

Pure, bounded loop (`<= len` iterations), zero stack bytes, verified and formally proved on `x86_64`, `arm64`, and `wasm32`.
