# cli/getopt_spec_lookup@0.0.0

## x86_64

Look up `flag` in a POSIX/GNU `getopt(3)` specification string `[optstr, optstr + len)` (e.g. `":ab:c::v"`): return `-1` if unknown or `':'`, `0` if no argument, `1` if required (`:`), or `2` if optional (`::`).

- ABI: `rdi = optstr` (readable, span `rsi`), `rsi = len`, `rdx = flag` (`0..255`) -> `rax = arg_kind` (`-1..2`).
- Edge cases on `":ab:c::v"`: `'a'` -> `0`; `'b'` -> `1`; `'c'` -> `2`; `'v'` -> `0`; `'z'` -> `-1`; `':'` -> `-1`; `""` -> `-1`.

## arm64

Look up `flag` in a POSIX/GNU `getopt(3)` specification string `[optstr, optstr + len)` (e.g. `":ab:c::v"`): return `-1` if unknown or `':'`, `0` if no argument, `1` if required (`:`), or `2` if optional (`::`).

- ABI: `x0 = optstr` (readable, span `x1`), `x1 = len`, `x2 = flag` (`0..255`) -> `x0 = arg_kind` (`-1..2`).
- Edge cases on `":ab:c::v"`: `'a'` -> `0`; `'b'` -> `1`; `'c'` -> `2`; `'v'` -> `0`; `'z'` -> `-1`; `':'` -> `-1`; `""` -> `-1`.
