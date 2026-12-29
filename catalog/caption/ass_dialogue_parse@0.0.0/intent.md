# caption/ass_dialogue_parse@0.0.0

Parse an ASS/SSA `Dialogue:` event line (`Dialogue: Layer,Start,End,Style,Name,MarginL,MarginR,MarginV,Effect,Text[\r\n]`) from `buf[0..len)`.

- Validates `"Dialogue:"` prefix, decimal `Layer` (`0..999999`), strict `H:MM:SS.cc` `Start` and `End` timestamps with `end_ms >= start_ms`, and 6 comma-separated metadata fields before `Text`.
- Writes 24-byte LE struct `{ u32 start_ms, u32 end_ms, u32 layer, u32 text_off, u32 text_len, u32 reserved }` to `out` only on success and returns `0`, or `-1` without modifying `out` on malformed input.
