# sync/sem_release@0.0.0

Overflow-safe bounded counting semaphore release.

- If `permits[0] <= max_permits` and `count <= max_permits - permits[0]`, adds `count` to `permits[0]` and returns `1`; else leaves memory unchanged and returns `0`.
