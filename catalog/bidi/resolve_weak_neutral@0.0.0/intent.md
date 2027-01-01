# bidi/resolve_weak_neutral

Build UAX #9 isolating run sequences (Rule X10 / BD13) and resolve weak types (Rules W1–W7), paired brackets (Rule N0 / BD16 with 63-entry bracket stack and trailing original-NSM propagation), and neutral/isolate types (Rules N1–N2).

## Interface
`resolve_weak_neutral(orig_cls, work_cls, levels, brackets, len, scratch) -> status`
- `orig_cls`: read-only original bidi classes (`0..22`, length `len <= 2048`).
- `work_cls`: read-write working bidi classes from `bidi/explicit_levels`, updated in place with resolved classes.
- `levels`: read-only embedding levels (`0..125`, or `0xFF` for X9-removed characters).
- `brackets`: read-only paired bracket bytes (`0..129`, as produced by `bidi/bracket_lookup`; all zeroes when no brackets).
- `len`: paragraph length (`0..2048`).
- `scratch`: writable 32,768-byte scratch buffer (`align: 8`). On entry, `scratch[0] & 1` supplies `para_level` (`0` = LTR, `1` = RTL).
- Returns `0` on success, `-1` if `len > 2048`.
