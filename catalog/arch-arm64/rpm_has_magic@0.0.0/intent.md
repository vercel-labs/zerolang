# arch-arm64/rpm_has_magic@0.0.0

Detect RPM v3/v4 package lead 4-byte magic.

Checks whether `buf[0..len)` is at least 96 bytes (RPM Lead size) and begins with `ed ab ee db`.
