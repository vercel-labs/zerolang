# midi/event_parse@0.0.0

Parse one Standard MIDI File track event starting at `buf[off..len)` given `running_status` (`0` or `0x80..0xef`).

- Decodes the 1..4-byte delta-time VLQ, resolves explicit or running channel status, and parses channel voice events (1 data byte for `0xc0`/`0xd0`, 2 data bytes for `0x80`/`0x90`/`0xa0`/`0xb0`/`0xe0`, validating data bytes `< 0x80`), Meta events (`0xff type vlq_len data`), and SysEx events (`0xf0`/`0xf7 vlq_len data`).
- Writes 24-byte LE struct `{ u32 delta_ticks, u32 status, u32 data1, u32 data2, u32 payload_off, u32 payload_len }` to `out` only on success and returns the next byte offset `<= len`, or `-1` on any truncated or malformed event.
