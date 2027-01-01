# video/webm_mux@0.0.0

Mux tracks and packet descriptors into a valid RFC 8794 / Matroska / WebM container stream (`EBML` header, `Segment`, `Info`, `Tracks`, `Cluster`s with `SimpleBlock` / `BlockGroup` and None / Xiph / Fixed / EBML lacing, and `Cues` seek index) with zero dynamic allocation.

## ABI

`webm_mux(payloads_in, payloads_len, meta_in, pkts_in, dst, dst_cap) -> out_len | -1`

- `payloads_in[0..payloads_len)`: readonly payload & CodecPrivate source buffer (`0..2097152`)
- `meta_in`: readonly 576-byte struct (`cfg[0..64)` + `tracks[64..576)`, matching `video/webm_demux`'s 64-byte TrackEntry layout):
  - `cfg[0..8]`: `timestamp_scale_ns` (`u64`; `0` defaults to `1000000`)
  - `cfg[8..16]`: `duration_f64_bits` (`u64` IEEE 754 f64; `0` omits `Duration`)
  - `cfg[16..20]`: `track_count` (`u32`, `1..8`)
  - `cfg[20..24]`: `pkt_count` (`u32`, `0..256`; records with `record_type != 1` are skipped)
  - `cfg[24..28]`: `mux_flags` (`u32`: bit0=`write_cues`, writes `Cues` with one `CuePoint` per Cluster)
  - `tracks[t*64..+64]` (`t = 0..track_count-1`):
    - `+0`: `track_number` (`u32`, `1..126`), `+4`: `track_type` (`1`=video, `2`=audio), `+8`: `codec_code` (`1`=V_VP8, `2`=V_VP9, `3`=V_AV1, `4`=A_VORBIS, `5`=A_OPUS), `+12`: `flags` (bit0=FlagDefault, bit1=FlagLacing, bit2=has_CodecPrivate), `+16`: `width_or_channels`, `+20`: `height_or_bitdepth`, `+32`: `codec_private_off`, `+36`: `codec_private_len`, `+40`: `default_duration_ns` (`u64`), `+48`: `sampling_freq_f64_bits` (`u64`), `+56`: `codec_delay_ns` (`u64`)
- `pkts_in`: readonly 8192-byte buffer holding `pkt_count` 32-byte records (same layout as `video/webm_demux` `records_out`):
  - `+0`: `record_type` (`1`=Packet; other values skipped), `+4`: `track_number` (`1..126`), `+8`: `pts` (`i64`), `+16`: `data_off` (`u32`), `+20`: `data_len` (`u32`), `+24`: `flags` (bit0=keyframe, bit1=invisible, bit2=discardable, bits3..4=lacing `0..3`, bit5=use_BlockGroup, bit6=has_BlockDuration, bit7=force_new_Cluster, bit8=`LACE_CONT`), `+28`: `duration` (`u32`)
- `payloads_in[0..payloads_len)`: readonly payload & CodecPrivate source buffer (`0..2097152`)
- `dst[0..dst_cap)`: readwrite output WebM buffer (`0..2097152`)
- Returns: total byte length written to `dst[0..out_len)`, or `-1` on invalid metadata, out-of-range payload slice, fixed-lacing size mismatch, or `dst_cap` overflow.

## Dependencies

- `video/ebml_vint_encode@0.0.0` (canonical EBML VINT encoding semantics)
- `video/ebml_elem_hdr_write@0.0.0` (canonical EBML element header encoding semantics)
