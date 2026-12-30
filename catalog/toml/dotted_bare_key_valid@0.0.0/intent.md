# toml/dotted_bare_key_valid@0.0.0

Return `1` if `[key, key + len)` is a valid TOML v1.0.0 dotted bare key (`seg(.seg)*` where each segment is one or more bytes in `[A-Za-z0-9_-]`, with no leading, trailing, or consecutive `'.'`), else `0`.
