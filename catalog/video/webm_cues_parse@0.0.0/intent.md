# video/webm_cues_parse@0.0.0

Parse a Matroska/WebM `Cues` (`0x1C53BB6B`) element (either with its outer `0x1C53BB6B` EBML element header or raw `Cues` payload bytes) from `src[0..len)` (`len` in `0..1048576`) into packed 32-byte little-endian Cue entries in `cues_out[0..cues_cap)`.

## Interface
`webm_cues_parse(src, len, cues_out, cues_cap) -> i64`
- `src` (`*const u8`, `len <= 1048576`): `Cues` element bytes or payload.
- `cues_out` (`*mut u8`, `cues_cap <= 65536`): receives `cue_count` × 32-byte LE records:
  - `[0..8]` `cue_time` (`u64`, from `CueTime` `0xB3`)
  - `[8..16]` `cluster_pos` (`u64`, from `CueClusterPosition` `0xF1`, Segment-relative byte offset)
  - `[16..24]` `rel_pos` (`u64`, from optional `CueRelativePosition` `0xF0`, default `0`)
  - `[24..28]` `track_number` (`u32`, from `CueTrack` `0xF7`, `>= 1`)
  - `[28..32]` `block_number` (`u32`, from optional `CueBlockNumber` `0x5378`, default `0`)
- Supports multiple `CuePoint` (`0xBB`) elements and multiple `CueTrackPositions` (`0xB7`) children per `CuePoint`; skips `Void` (`0xEC`) and unknown child elements.
- Returns `cue_count` (`0..2048`) on success, or `-1` on malformed/truncated EBML, missing required `CueTime`/`CueTrack`/`CueClusterPosition`, container boundary overrun, or insufficient `cues_cap`.
