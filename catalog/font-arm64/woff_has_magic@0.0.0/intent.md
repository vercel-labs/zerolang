# font-arm64/woff_has_magic@0.0.0

Detect W3C WOFF 1.0 font container magic.

Checks whether `buf[0..len)` is at least 44 bytes (WOFF 1.0 header size) and begins with ASCII `wOFF` (`77 4f 46 46`).
