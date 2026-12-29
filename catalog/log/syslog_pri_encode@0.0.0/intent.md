# log/syslog_pri_encode@0.0.0

## x86_64

Encode an RFC 5424 §6.2.1 syslog PRI value (`facility * 8 + severity`, `0..191`) from `facility` (`0..23`) and `severity` (`0..7`).

- ABI: `rdi = facility` (`0..23`), `rsi = severity` (`0..7`) -> `rax = pri` (`0..191`).
- Edge cases: `(0, 0) -> 0`; `(4, 2) -> 34` (auth crit); `(20, 5) -> 165` (local4 notice); `(23, 7) -> 191`.

## arm64

Encode an RFC 5424 §6.2.1 syslog PRI value (`facility * 8 + severity`, `0..191`) from `facility` (`0..23`) and `severity` (`0..7`).

- ABI: `x0 = facility` (`0..23`), `x1 = severity` (`0..7`) -> `x0 = pri` (`0..191`).
- Edge cases: `(0, 0) -> 0`; `(4, 2) -> 34` (auth crit); `(20, 5) -> 165` (local4 notice); `(23, 7) -> 191`.
