# nanoid-arm64/encode_url_bytes@0.0.0

Encodes `len` random bytes from `src` into `len` URL-safe NanoID characters in `dst` using `(src[i] & 63)` with zero modulo bias, requiring disjoint `src` and `dst` spans and returning `0`.

- Zero stack bytes, zero callee-saved registers modified, arbitrary 1-byte alignment.
