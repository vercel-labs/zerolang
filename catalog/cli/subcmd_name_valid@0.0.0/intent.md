# cli/subcmd_name_valid@0.0.0

## x86_64

Return `1` if `[name, name + len)` is a valid lowercase CLI subcommand identifier matching `^[a-z][a-z0-9_-]*$`, else `0`.

- ABI: `rdi = name` (readable, span `rsi`), `rsi = len` -> `rax = valid` (`0 | 1`).
- Edge cases: `""` -> `0`; `"build"` -> `1`; `"xplat-verify"` -> `1`; `"test_2"` -> `1`; `"Build"` -> `0`; `"-h"` -> `0`; `"2d"` -> `0`; `"a:b"` -> `0`.

## arm64

Return `1` if `[name, name + len)` is a valid lowercase CLI subcommand identifier matching `^[a-z][a-z0-9_-]*$`, else `0`.

- ABI: `x0 = name` (readable, span `x1`), `x1 = len` -> `x0 = valid` (`0 | 1`).
- Edge cases: `""` -> `0`; `"build"` -> `1`; `"xplat-verify"` -> `1`; `"test_2"` -> `1`; `"Build"` -> `0`; `"-h"` -> `0`; `"2d"` -> `0`; `"a:b"` -> `0`.
