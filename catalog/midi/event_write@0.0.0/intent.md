# midi/event_write@0.0.0

Encode a Standard MIDI File channel voice track event (1..4-byte VLQ `delta`, `status`, and 1 or 2 7-bit data bytes) into `dst[0..dst_len)`.

- Validates `delta <= 0x0fffffff`, `status in 0x80..0xef`, `data1 <= 0x7f`, `data2 <= 0x7f` (for 2-data-byte statuses outside `0xc0..0xdf`), and `dst_len >= total`.
- Returns bytes written (`3..7`) on success, or `-1` on invalid parameters or short buffer (failing closed without writing `dst`).
