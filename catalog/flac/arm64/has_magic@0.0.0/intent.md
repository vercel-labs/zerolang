# flac-arm64/has_magic@0.0.0

Detect RFC 9639 FLAC stream header magic.

Checks whether `buf[0..len)` is at least 42 bytes (magic + mandatory STREAMINFO block) and begins with ASCII `fLaC` (`66 4c 61 43`).
