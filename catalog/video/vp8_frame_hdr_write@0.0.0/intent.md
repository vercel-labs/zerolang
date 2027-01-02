# video/vp8_frame_hdr_write@0.0.0

Exact RFC 6386 §9.1 VP8 uncompressed data chunk writer for both keyframes (`10` bytes: 3-byte frame tag + `0x9d 0x01 0x2a` start code + 14-bit width/height & 2-bit scales) and inter-frames (`3` bytes: 3-byte frame tag).

## Signature
`(params: ptr<u8>, out_buf: ptr<u8>) -> i64`
- `params` (`read`, `align: 4`, `32` bytes = `8 × u32 LE`): `[0]=frame_type (0|1)`, `[1]=version (0..3)`, `[2]=show_frame (0|1)`, `[3]=first_part_size (1..524287)`, `[4]=width (1..16383)`, `[5]=height (1..16383)`, `[6]=horiz_scale (0..3)`, `[7]=vert_scale (0..3)`.
- `out_buf` (`write`, `align: 1`, `16` bytes): destination header buffer.
- Returns written byte count (`10` for keyframe, `3` for inter-frame), or `-1` on invalid parameters.
