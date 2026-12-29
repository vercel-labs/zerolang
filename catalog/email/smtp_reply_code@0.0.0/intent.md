# email/smtp_reply_code@0.0.0

## x86_64

Parse an RFC 5321 §4.2 3-digit SMTP reply code (`200..599`) at the start of `[line, line + len)` (terminated by end-of-span, SP, `'-'` multiline continuation, CR, or LF), returning the code or `-1` if malformed.

- ABI: `rdi = line` (readable, span `rsi`), `rsi = len` -> `rax = code` (`-1` or `200..599`).
- Edge cases: `"220 mx"` -> `220`; `"250-PIPELINING"` -> `250`; `"354\r\n"` -> `354`; `"550"` -> `550`; `"199"` -> `-1`; `"600"` -> `-1`; `"2500"` -> `-1`; `"25"` -> `-1`.

## arm64

Parse an RFC 5321 §4.2 3-digit SMTP reply code (`200..599`) at the start of `[line, line + len)` (terminated by end-of-span, SP, `'-'` multiline continuation, CR, or LF), returning the code or `-1` if malformed.

- ABI: `x0 = line` (readable, span `x1`), `x1 = len` -> `x0 = code` (`-1` or `200..599`).
- Edge cases: `"220 mx"` -> `220`; `"250-PIPELINING"` -> `250`; `"354\r\n"` -> `354`; `"550"` -> `550`; `"199"` -> `-1`; `"600"` -> `-1`; `"2500"` -> `-1`; `"25"` -> `-1`.
