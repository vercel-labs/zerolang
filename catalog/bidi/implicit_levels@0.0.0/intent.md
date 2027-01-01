# bidi/implicit_levels

Apply UAX #9 Rules I1 and I2 (implicit embedding level resolution) followed by Rule L1 (resetting segment/paragraph separators and trailing whitespace/isolate characters to `para_level`), and return the maximum resolved non-X9 level (`0..126`).

## Interface
`implicit_levels(orig_cls, work_cls, levels, len, para_level) -> max_level`
- `orig_cls`: read-only original bidi classes (`0..22`) before overrides/resolution (used for Rule L1).
- `work_cls`: read-only resolved bidi classes after W1–W7/N0/N1–N2 (used for Rules I1/I2).
- `levels`: read-write embedding levels (`0..125`, or `0xFF` for X9-removed characters), updated in place to final resolved levels (`0..126`, `0xFF` preserved).
- `len`: sequence length (`0..65536`).
- `para_level`: paragraph embedding level (`0` or `1`).
- Returns `max_level` (`0..126`).
