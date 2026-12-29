# pgwire-arm64/is_startup_v3@0.0.0

Detect PostgreSQL v3.0 StartupMessage header.

Checks whether `buf[0..len)` is at least 8 bytes and declares PostgreSQL §55.7 protocol version 3.0 (`00 03 00 00` BE) at `buf[4..8]`.
