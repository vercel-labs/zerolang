# midi/smf_hdr_parse@0.0.0

Parse and validate a 14-byte Standard MIDI File `MThd` header from `buf[0..len)`.

- Validates `len >= 14`, `"MThd"` magic, BE header length `6`, format `0..2`, `ntrks >= 1` (`ntrks == 1` required when `format == 0`), and either metrical PPQN division (`1..32767`, `division_kind = 0`) or SMPTE division (FPS `-24`/`-25`/`-29`/`-30` and ticks-per-frame `1..255`, `division_kind = 1`).
- Writes 16-byte LE struct `{ u32 format, u32 ntrks, u32 division_kind, u32 division_val }` to `out` only on success and returns `14`, or `-1` on malformed/truncated input.
