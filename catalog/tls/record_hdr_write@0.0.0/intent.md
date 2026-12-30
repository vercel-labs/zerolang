# tls/record_hdr_write@0.0.0

Validate and write a 5-byte TLS record header `(ct, ver, plen)` (`ct in 20..24`, `ver in 0x0300..0x0304`, `plen <= 18432`) into `out[0..out_len)` (`out_len >= 5`), returning `5` on success or `-1` (leaving memory untouched) if invalid or short.

Pure memory-write leaf, 0 stack bytes.
