# time-arm64/quarter_from_month@0.0.0

Maps a Gregorian calendar month (`1..12`) to its calendar quarter (`1..4`), returning `0` if `month` is outside `1..12`.

- Zero stack bytes, zero callee-saved registers modified, pure straight-line logic.
