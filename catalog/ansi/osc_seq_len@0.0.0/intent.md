# ansi/osc_seq_len@0.0.0

## x86_64

Return the total byte length of a complete ECMA-48 / xterm OSC escape sequence (`ESC ']'` ... terminated by BEL `0x07` or ST `ESC '\\'`) at `[buf, buf + len)`, or `0` if invalid or incomplete.

- ABI: `rdi = buf` (readable, span `rsi`), `rsi = len` -> `rax = seq_len` (`0` or `3..len`).
- Edge cases: `"\x1b]0;hi\x07rest"` -> `7`; `"\x1b]8;;https://a\x1b\\link"` -> `16`; `"\x1b]\x07"` -> `3`; `"\x1b]0;hi\x1bx"` (bad ESC) -> `0`; `"\x1b]0;hi"` (unterminated) -> `0`.

## arm64

Return the total byte length of a complete ECMA-48 / xterm OSC escape sequence (`ESC ']'` ... terminated by BEL `0x07` or ST `ESC '\\'`) at `[buf, buf + len)`, or `0` if invalid or incomplete.

- ABI: `x0 = buf` (readable, span `x1`), `x1 = len` -> `x0 = seq_len` (`0` or `3..len`).
- Edge cases: `"\x1b]0;hi\x07rest"` -> `7`; `"\x1b]8;;https://a\x1b\\link"` -> `16`; `"\x1b]\x07"` -> `3`; `"\x1b]0;hi\x1bx"` (bad ESC) -> `0`; `"\x1b]0;hi"` (unterminated) -> `0`.
