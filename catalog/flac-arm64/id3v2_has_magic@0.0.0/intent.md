# flac-arm64/id3v2_has_magic@0.0.0

Detect ID3v2.2/v2.3/v2.4 header magic and synchsafe size.

Checks whether `buf[0..len)` is at least 10 bytes, begins with `ID3`, has major version `buf[3]` in `2..4`, and has all four synchsafe size bytes `buf[6..10]` `< 0x80`.
