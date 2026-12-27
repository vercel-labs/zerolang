# codec-arm64/url_percent_encode_byte@0.0.0

Encodes a single byte per RFC 3986 into writable 3-byte `dst[0..3)`: writes `dst[0]=byte` and returns `1` if unreserved, or writes uppercase `%XX` and returns `3` otherwise.

- 0 stack bytes, 0 callee-saved registers modified, table-free.
