# compress-arm64/zlib_cmf_valid@0.0.0

Validates an RFC 1950 zlib CMF (Compression Method and Flags) byte for DEFLATE: returns `1` iff `CM == 8` (`cmf & 0x0f == 8`) and `CINFO <= 7` (`(cmf >> 4) <= 7`), otherwise `0`.

- Straight-line, zero stack bytes, zero callee-saved registers modified.
- Pure register-only routine with no memory accesses.
