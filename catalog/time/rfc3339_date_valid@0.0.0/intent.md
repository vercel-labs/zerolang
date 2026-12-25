# time/rfc3339_date_valid

Validate that `[buf, buf + len)` is an exact 10-byte RFC 3339 full-date (`YYYY-MM-DD`) with valid month (`01..12`) and Gregorian day range including leap-year February 29. Returns `1` if valid, `0` otherwise.
