# cli-arm64/opt_short_has@0.0.0

Check whether a bounded POSIX short option cluster `[arg, arg + len)` (`len >= 2`, `arg[0] == '-'`, `arg[1] != '-'`) contains flag byte `flag` at any offset in `[1, len)`. Returns `1` if present, `0` otherwise.
