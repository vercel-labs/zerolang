# font-arm64/arrow_has_magic@0.0.0

Detect Apache Arrow IPC file format magic.

Checks whether `buf[0..len)` is at least 16 bytes and begins with ASCII `ARROW1` (`41 52 52 4f 57 31`).
