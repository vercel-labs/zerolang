# tls/alert_parse@0.0.0

Validate a 2-byte RFC 8446 / 5246 TLS Alert payload `[buf, buf + len)` (`len >= 2`, `buf[0]` in `{1, 2}`) and return `(level << 8) | description` (`0x0100..0x02ff`), or `-1` if short or malformed.

Pure leaf, 0 stack bytes.
