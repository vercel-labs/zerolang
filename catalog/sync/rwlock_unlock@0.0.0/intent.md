# sync/rwlock_unlock@0.0.0

Unified reader/writer lock unlock (`WRITE_LOCKED = 0x40000000`).

- Writer (`state[0] == 0x40000000`): resets `state[0] = 0` and returns `2` (wake all).
- Reader (`1 <= state[0] < 0x40000000`): decrements `state[0]` and returns `1` if last reader (`new == 0`, wake writer) or `0` otherwise.
- Unlocked or invalid (`0` or `> 0x40000000`): leaves memory unchanged and returns `3` (`ERR_INVALID`).
