# arch-arm64/ar_has_magic@0.0.0

Detect POSIX ar / .deb / .a archive 8-byte magic.

Checks whether `buf[0..len)` is at least 8 bytes and begins with ASCII `!<arch>\n` (`21 3c 61 72 63 68 3e 0a`).
