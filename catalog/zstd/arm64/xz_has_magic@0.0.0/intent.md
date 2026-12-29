# zstd-arm64/xz_has_magic@0.0.0

Detect XZ Stream Header 6-byte magic prefix.

Checks whether `buf[0..len)` is at least 12 bytes and begins with the XZ Utils §2.1.1.1 magic `fd 37 7a 58 5a 00` (`\xfd7zXZ\0`).
