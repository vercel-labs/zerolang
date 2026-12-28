# pgwire-arm64/is_cancel_request@0.0.0

Detect PostgreSQL v3 CancelRequest packet.

Checks whether `buf[0..len)` is at least 16 bytes with length `16` (`00 00 00 10`) and PostgreSQL §55.7 CancelRequest code `80877102` (`04 d2 16 2e`).
