# Intent: sys-arm64/write_all@0.0.0

Write all `count` bytes from `buf` to file descriptor `fd` via repeated Linux AArch64 `write` (`SYS_write = 64`) syscalls, retrying `-EINTR` (`-4`) and returning `-EIO` (`-5`) on zero-length progress.
