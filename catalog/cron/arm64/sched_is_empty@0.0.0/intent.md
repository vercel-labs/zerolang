# cron-arm64/sched_is_empty@0.0.0

Tests whether any of the 5 field masks in a 40-byte cron schedule has zero valid bits enabled (`min 0..59`, `hour 0..23`, `dom 1..31`, `month 1..12`, `dow 0..6`), returning `1` if empty (unsatisfiable) and `0` otherwise.

- Zero stack bytes, zero callee-saved registers modified, arbitrary 1-byte alignment.
