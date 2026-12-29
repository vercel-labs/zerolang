# pem-arm64/label_end_off@0.0.0

Given an RFC 7468 `"-----BEGIN "` line `[buf, buf + len)`, scan the printable label for the closing `"-----"` delimiter and return its start byte offset (`>= 12`), or `-1` if the prefix, label bytes, or closing dashes are invalid or missing.

- ABI: `x0 = buf` (readable, span `x1`), `x1 = len` -> `x0 = off` (`-1` or `12..len-5`).
- Edge cases: `"-----BEGIN CERTIFICATE-----"`->`22`; internal hyphen `"-----BEGIN X-FOO-----"`->`16`; empty label `"-----BEGIN -----"`->`-1`; only 4 closing dashes->`-1`; newline inside label->`-1`.
