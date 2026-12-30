# toml/local_date_valid@0.0.0

Return `1` if `[buf, buf + len)` is a syntactically valid TOML v1.0.0 RFC 3339 local date (`YYYY-MM-DD`, exact 10 bytes, month `01..12`, day `01..31`), else `0`.
