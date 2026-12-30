# pem/end_label_end_off@0.0.0

## x86_64

Given an RFC 7468 `"-----END "` post-encapsulation boundary line `[buf, buf + len)`, scan the non-empty printable label for the closing `"-----"` delimiter and return its start byte offset (`>= 10`), or `-1` if the prefix, label bytes, or closing dashes are invalid or missing.

- ABI: `rdi = buf` (readable, span `rsi`), `rsi = len` -> `rax = off` (`-1` or `10..len-5`).

## arm64

Scan `"-----END <LABEL>-----"` and return offset of closing `"-----"` (`>= 10`), else `-1`.

- ABI: `x0 = buf` (readable, span `x1`), `x1 = len` -> `x0 = off` (`-1` or `10..len-5`).

## wasm32

Scan `"-----END <LABEL>-----"` and return offset of closing `"-----"` (`>= 10`), else `-1`.
