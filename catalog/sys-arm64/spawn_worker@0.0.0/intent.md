# Intent: sys-arm64/spawn_worker@0.0.0

Allocate a guard-bracketed worker stack with `mmap` (`SYS_mmap = 222`) and spawn a worker thread with `clone` (`SYS_clone = 220`), releasing the reservation via `munmap` (`SYS_munmap = 215`) on failure.
