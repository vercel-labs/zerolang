# sh/shebang_interp_off@0.0.0

## x86_64

If `[buf, buf + len)` starts with a POSIX shebang `"#!"`, skip optional SP/HTAB and return the byte offset of the non-empty interpreter path (rejecting NUL, CR, LF, or EOF before any interpreter byte), else `-1`.

- ABI: `rdi = buf` (readable, span `rsi`), `rsi = len` -> `rax = interp_off` (`-1` or `2..len-1`).
- Edge cases: `"#!/bin/sh\n"` -> `2`; `"#! /usr/bin/env bash\n"` -> `3`; `"#!\t /bin/sh"` -> `4`; `"#!\n"`, `"#!   "`, `"# comment"` -> `-1`.

## arm64

If `[buf, buf + len)` starts with a POSIX shebang `"#!"`, skip optional SP/HTAB and return the byte offset of the non-empty interpreter path (rejecting NUL, CR, LF, or EOF before any interpreter byte), else `-1`.

- ABI: `x0 = buf` (readable, span `x1`), `x1 = len` -> `x0 = interp_off` (`-1` or `2..len-1`).
- Edge cases: `"#!/bin/sh\n"` -> `2`; `"#! /usr/bin/env bash\n"` -> `3`; `"#!\t /bin/sh"` -> `4`; `"#!\n"`, `"#!   "`, `"# comment"` -> `-1`.
