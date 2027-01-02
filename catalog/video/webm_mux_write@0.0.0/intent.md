# video/webm_mux_write@0.0.0

Standards-compliant Matroska/WebM (RFC 8794) VP8 container muxer writing a complete self-contained `.webm` stream (`EBML` header `DocType="webm"` v2, `Segment`, `Info` `TimecodeScale=1ms`, `Tracks` `V_VP8` with `PixelWidth`/`PixelHeight`, `Cluster` with `u32 BE` `Timestamp`, and `SimpleBlock` with Track 1, relative timestamp 0, keyframe flag `0x80`/`0x00`, and raw VP8 frame payload).

## Signature
`(frame: ptr<u8>, frame_len: u64, meta: ptr<u8>, out_buf: ptr<u8>, out_cap: u64) -> i64`
- `frame` (`read`, `align: 1`, `frame_len`, `1..3072` bytes): encoded VP8 frame bytes.
- `frame_len`: `1..3072`.
- `meta` (`read`, `align: 4`, `16` bytes = `4 × u32 LE`): `[0]=width (1..16383)`, `[1]=height (1..16383)`, `[2]=timestamp_ms (u32)`, `[3]=is_keyframe (0|1)`.
- `out_buf` (`write`, `align: 1`, `4096` bytes): destination WebM buffer.
- `out_cap`: `128..4096` bytes (`>= 113 + frame_len`).
- Returns total written bytes (`113 + frame_len`) on success, or `-1` on invalid parameters or `out_cap` overflow.
