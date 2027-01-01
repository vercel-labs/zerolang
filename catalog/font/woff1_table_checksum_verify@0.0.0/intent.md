# font/woff1_table_checksum_verify

Compute and verify the OpenType / SFNT / WOFF 1.0 big-endian `uint32` table checksum
(W3C WOFF 1.0 §4) over `buf[0..len)`.

Sums `buf[0..len)` as big-endian `uint32` words modulo 2^32, right-zero-padding any trailing
1..3 bytes when `len` is not a multiple of 4. When `is_head == 1` (verifying the `'head'`
table), bytes `8..11` (`checkSumAdjustment`) are treated as zero and `len < 12` fails closed.
Calling with `expected = 0xB1B0AFBA` and `is_head = 0` over an entire assembled SFNT buffer
also verifies the whole-font `head.checkSumAdjustment`.

Returns `1` when the computed checksum equals `expected`, `0` on mismatch, or `-1` on invalid
arguments (`is_head > 1`, or `is_head == 1 && len < 12`).
