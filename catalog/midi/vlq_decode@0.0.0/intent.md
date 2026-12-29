# midi/vlq_decode@0.0.0

Decode a 1..4-byte Standard MIDI File Variable-Length Quantity (VLQ, 7 bits per byte, MSB continuation flag, max `0x0fffffff`) from `buf[0..len)`.

- Writes the decoded 28-bit unsigned value (`u32` LE) to `out[0..4]` only on success and returns bytes consumed (`1..4`).
- Fails closed (`-1`) without modifying `out` on empty input, truncated continuation bytes, or VLQs exceeding 4 bytes.
