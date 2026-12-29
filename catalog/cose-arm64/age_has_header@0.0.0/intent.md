# cose-arm64/age_has_header@0.0.0

Detect age v1 file encryption 22-byte header line.

Checks whether `buf[0..len)` is at least 22 bytes and begins with the exact age v1 header line `age-encryption.org/v1\n`.
