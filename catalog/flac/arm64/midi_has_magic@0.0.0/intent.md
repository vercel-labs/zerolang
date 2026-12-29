# flac-arm64/midi_has_magic@0.0.0

Detect Standard MIDI File MThd header magic and length.

Checks whether `buf[0..len)` is at least 14 bytes, begins with ASCII `MThd` (`4d 54 68 64`), and declares big-endian header length `6` (`00 00 00 06`).
