# xml/entity_ref_len@0.0.0

## x86_64

Validate and return the total byte length of an ASCII XML/HTML entity or character reference starting at `buf[0] == '&'` (`&[A-Za-z][A-Za-z0-9]*;`, `&#[0-9]+;`, or `&#[xX][0-9A-Fa-f]+;`), or `0` if invalid or unterminated.

- ABI: `rdi = buf` (readable, span `rsi`), `rsi = len` -> `rax = ref_len` (`0` or `3..len`).
- Edge cases: `"&amp;rest"` -> `5`; `"&#65;"` -> `5`; `"&#x3C;"` -> `6`; `"&sup2;"` -> `6`; `"&;"`, `"&#;"`, `"&#x;"`, `"&#12a;"`, `"&#x1g;"`, `"&amp"` -> `0`.

## arm64

Validate and return the total byte length of an ASCII XML/HTML entity or character reference starting at `buf[0] == '&'` (`&[A-Za-z][A-Za-z0-9]*;`, `&#[0-9]+;`, or `&#[xX][0-9A-Fa-f]+;`), or `0` if invalid or unterminated.

- ABI: `x0 = buf` (readable, span `x1`), `x1 = len` -> `x0 = ref_len` (`0` or `3..len`).
- Edge cases: `"&amp;rest"` -> `5`; `"&#65;"` -> `5`; `"&#x3C;"` -> `6`; `"&sup2;"` -> `6`; `"&;"`, `"&#;"`, `"&#x;"`, `"&#12a;"`, `"&#x1g;"`, `"&amp"` -> `0`.
