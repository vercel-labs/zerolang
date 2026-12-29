# arch-arm64/sevenz_has_magic@0.0.0

Detect 7-Zip SignatureHeader 6-byte magic.

Checks whether `buf[0..len)` is at least 32 bytes (7z SignatureHeader size) and begins with `37 7a bc af 27 1c`.
