# flac-arm64/ogg_has_magic@0.0.0

Detect RFC 3533 Ogg page v0 header magic.

Checks whether `buf[0..len)` is at least 27 bytes, begins with ASCII `OggS` (`4f 67 67 53`), and has stream structure version `buf[4] == 0`.
