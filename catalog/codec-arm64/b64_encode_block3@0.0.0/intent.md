# codec-arm64/b64_encode_block3@0.0.0

Encodes a 3-byte binary block `src[0..3)` into 4 RFC 4648 standard Base64 ASCII characters in disjoint writable `dst[0..4)` without lookup tables, returning `4`.

- 0 stack bytes, 0 callee-saved registers modified, table-free.
