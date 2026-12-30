# midi/vlq_encode@0.0.0

Encode a 28-bit unsigned Standard MIDI File Variable-Length Quantity (`val <= 0x0fffffff`) into 1..4 big-endian 7-bit-per-byte continuation bytes in `out[0..out_len)`.

- Returns the number of bytes written (`1..4`) on success, or `-1` if `val > 0x0fffffff` or `out_len` is smaller than the encoded length (failing closed without writing `out`).
