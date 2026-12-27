# http-arm64/is_tchar@0.0.0

Classify whether an 8-bit unsigned byte is an RFC 9110 §5.6.2 HTTP token character (`tchar`: `!#$%&'*+-.^_\`|~`, `0-9`, `A-Z`, `a-z`).

- Returns `1` if `byte` is a `tchar`, `0` otherwise.
- Pure, straight-line, zero stack bytes, zero callee-saved registers modified.
