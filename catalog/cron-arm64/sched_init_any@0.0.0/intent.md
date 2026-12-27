# cron-arm64/sched_init_any@0.0.0

Initializes a 40-byte 5-field cron schedule (`* * * * *`) with all valid bits enabled (`min 0..59`, `hour 0..23`, `dom 1..31`, `month 1..12`, `dow 0..6`), returning `0`.

- Zero stack bytes, zero callee-saved registers modified, arbitrary 1-byte alignment.
