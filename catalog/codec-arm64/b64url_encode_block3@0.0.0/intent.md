# codec-arm64/b64url_encode_block3@0.0.0

Encodes a 3-byte binary block `src[0..3)` into 4 RFC 4648 §5 URL-safe Base64 ASCII characters (`A-Z`, `a-z`, `0-9`, `-`, `_`) in disjoint writable `dst[0..4)`, returning `4`.

- 0 stack bytes, 0 callee-saved registers modified, table-free.
