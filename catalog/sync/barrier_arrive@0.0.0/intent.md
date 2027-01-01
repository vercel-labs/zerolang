# sync/barrier_arrive@0.0.0

Reusable cyclic barrier arrival (`hdr[0] = arrived`, `hdr[1] = epoch`, `16` bytes).

- If `parties == 0`, leaves memory unchanged and returns `0`.
- If `hdr[0] >= parties - 1`, resets `hdr[0] = 0`, increments `hdr[1] = epoch + 1`, and returns `2` (`LEADER`).
- Otherwise increments `hdr[0] = arrived + 1`, leaves `hdr[1]` unchanged, and returns `1` (`FOLLOWER`).
