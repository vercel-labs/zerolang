# sync/sem_try_acquire@0.0.0

Counting semaphore non-blocking acquire.

- If `count > 0` and `permits[0] >= count`, subtracts `count` from `permits[0]` and returns `1`; else leaves memory unchanged and returns `0`.
