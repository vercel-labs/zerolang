# url-arm64/host_end@0.0.0

Scan the end offset of an RFC 3986 §3.2.2 URI host component (bracketed IP-literal `[...]` or unbracketed reg-name/IPv4) at the start of `[buf, buf + len)`.

- For bracketed literals (`[...]`), validates non-empty interior hex/colon/dot bytes and returns the offset immediately after `']'`.
- For unbracketed hosts, stops before `':'`, `'/'`, `'?'`, `'#'`, or EOF, rejecting control/space/DEL/non-ASCII bytes (`-1`).
- Pure, bounded loop (`<= len` iterations), zero stack bytes, zero callee-saved registers modified.
