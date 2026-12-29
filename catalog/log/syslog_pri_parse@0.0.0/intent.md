# log/syslog_pri_parse@0.0.0

## x86_64

Parse an RFC 5424 §6.2.1 `<PRI>` prefix (`<0>`..`<191>`, rejecting leading zeros on multi-digit values) at the start of `[buf, buf + len)`, returning the PRI integer (`0..191`) or `-1` if malformed or out of range.

- ABI: `rdi = buf` (readable, span `rsi`), `rsi = len` -> `rax = pri` (`-1` or `0..191`).
- Edge cases: `"<0>"` -> `0`; `"<34>Oct"` -> `34`; `"<165>1 ..."` -> `165`; `"<191>"` -> `191`; `"<192>"` -> `-1`; `"<00>"` -> `-1`; `"<01>"` -> `-1`; `"<>"` -> `-1`; `"<1234>"` -> `-1`.

## arm64

Parse an RFC 5424 §6.2.1 `<PRI>` prefix (`<0>`..`<191>`, rejecting leading zeros on multi-digit values) at the start of `[buf, buf + len)`, returning the PRI integer (`0..191`) or `-1` if malformed or out of range.

- ABI: `x0 = buf` (readable, span `x1`), `x1 = len` -> `x0 = pri` (`-1` or `0..191`).
- Edge cases: `"<0>"` -> `0`; `"<34>Oct"` -> `34`; `"<165>1 ..."` -> `165`; `"<191>"` -> `191`; `"<192>"` -> `-1`; `"<00>"` -> `-1`; `"<01>"` -> `-1`; `"<>"` -> `-1`; `"<1234>"` -> `-1`.
