# codec-arm64/b64url_decode_block4@0.0.0

Decodes 4 RFC 4648 §5 URL-safe Base64 ASCII characters `src[0..4)` into 3 binary bytes in disjoint writable `dst[0..3)`, returning `3` on success or `-22` (`-EINVAL`) on any invalid character (including `+` or `/`).

- 0 stack bytes, 0 callee-saved registers modified, table-free.
