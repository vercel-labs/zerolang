# gzip-arm64/zlib_cmf_valid@0.0.0

Validate RFC 1950 ZLIB CMF header byte.

Returns `1` iff RFC 1950 §2.2 ZLIB CMF byte has `CM == 8` (DEFLATE) and `CINFO <= 7` (window size <= 32 KiB), else `0`.
