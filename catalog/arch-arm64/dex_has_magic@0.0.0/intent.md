# arch-arm64/dex_has_magic@0.0.0

Detect Android Dalvik Executable (DEX) 8-byte header magic.

Checks whether `buf[0..len)` is at least 112 bytes (DEX header_item size), begins with `dex\n`, has 3 ASCII version digits at `buf[4..7]`, and NUL at `buf[7]`.
