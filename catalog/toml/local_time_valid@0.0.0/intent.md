# toml/local_time_valid@0.0.0

Return `1` if `[buf, buf + len)` is a syntactically valid TOML v1.0.0 RFC 3339 local time (`HH:MM:SS` or `HH:MM:SS.frac`, hour `00..23`, minute `00..59`, second `00..60`, optional `'.'` followed by one or more ASCII digits), else `0`.
