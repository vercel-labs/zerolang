# compress/gzip_hdr_len

Validate a fixed-size RFC 1952 gzip header (`1F 8B 08`, flags using only FTEXT/FHCRC/FEXTRA with no NUL-terminated FNAME/FCOMMENT) at `[buf, buf + len)` and return its exact byte length (`>= 10`), or `-1` if invalid, unsupported flags, or truncated.
