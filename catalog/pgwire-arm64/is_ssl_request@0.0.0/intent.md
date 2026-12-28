# pgwire-arm64/is_ssl_request@0.0.0

Detect PostgreSQL v3 SSLRequest packet.

Checks whether `buf[0..len)` is at least 8 bytes with length `8` (`00 00 00 08`) and PostgreSQL §55.7 SSLRequest code `80877103` (`04 d2 16 2f`).
