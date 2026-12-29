# ogg/page_parse@0.0.0

Parse and verify an RFC 3533 Ogg v0 page from `buf[0..len)`, including lacing table body-length summation and Ogg CRC-32 (non-reflected polynomial `0x04c11db7`, zeroing header bytes `22..25`) verification.

- Validates `len >= 27`, `"OggS"` capture pattern, stream structure version `0`, header type `0..7`, `27 + nseg + body_len <= len`, and matching stored CRC-32.
- Writes 32-byte LE struct `{ u32 header_type, u32 serial, u32 seqno, u32 nseg, u32 hdr_len, u32 body_len, u64 granule_pos }` to `out` only on success and returns total page byte length (`27 + nseg + body_len`), or `-1` on malformed/truncated/bad-CRC input.
