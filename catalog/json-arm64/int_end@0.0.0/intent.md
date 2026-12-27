# json-arm64/int_end@0.0.0

Scan the integer prefix of an RFC 8259 §6 JSON number (`-?(0|[1-9][0-9]*)`) at the start of `[buf, buf + len)`.

- Rejects empty input, bare `-`, leading `+`, non-digit starts, and forbidden leading zeros (`00`, `01`, `-01`), returning `-1`.
- Stops immediately after the integer digits (at EOF, `.`, `e`/`E`, or any non-digit byte) and returns the offset (`1..len`).
- Pure, bounded loop (`<= len` iterations), zero stack bytes, zero callee-saved registers modified.
