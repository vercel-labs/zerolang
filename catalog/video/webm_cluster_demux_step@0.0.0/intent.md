# video/webm_cluster_demux_step@0.0.0

Parses one EBML element step from a Matroska/WebM `Cluster` byte stream (`2..65536` bytes) starting at `pos`: decodes the EBML VINT element ID (`1..4` bytes) and data size (`1..4` bytes), classifies `Cluster` (`0x1F43B675`, kind `1`), `Timestamp` (`0xE7`, kind `2`), `SimpleBlock`/`Block` (`0xA3`/`0xA1`, kind `3` with VINT `track_num`, signed `i16` relative timecode, `flags`, and frame payload offset/length), `BlockGroup` (`0xA0`, kind `4`), or skippable leaf (`0`), writes a 32-byte descriptor, and returns `next_pos`.

## Signature
`(buf: ptr<u8>, buf_len: u64, pos: u64, out_ev: ptr<u8>) -> i64`
- `buf` (`read`, `align: 1`, `buf_len` in `[2, 65536]`): WebM/Matroska byte stream.
- `pos`: current byte offset (`0 .. buf_len - 1`).
- `out_ev` (`write`, `align: 4`, `32` bytes): receives `{ elem_id, kind, track_or_ts, rel_tc, flags, payload_off, payload_len, next_pos }`.
- Returns `next_pos` (`pos < next_pos <= buf_len`) on success, or `-1` on malformed/truncated EBML element or out-of-bounds payload.
