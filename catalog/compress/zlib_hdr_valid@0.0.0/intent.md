# compress/zlib_hdr_valid

Validate an RFC 1950 zlib stream header at `[buf, buf + len)`: checks CM=8 (DEFLATE), CINFO<=7, `((CMF<<8)|FLG) % 31 == 0`, and FDICT length. Returns `2` (standard header), `6` (with 4-byte FDICT), or `0` if invalid or truncated.
