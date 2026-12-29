# log/syslog_pri_severity@0.0.0

## x86_64

Extract the RFC 5424 §6.2.1 syslog severity (`pri & 7`, `0..7`) from a PRI value (`0..191`).

- ABI: `rdi = pri` (`0..191`) -> `rax = severity` (`0..7`).
- Edge cases: `0 -> 0` (emerg); `34 -> 2` (crit); `165 -> 5` (notice); `191 -> 7` (debug).

## arm64

Extract the RFC 5424 §6.2.1 syslog severity (`pri & 7`, `0..7`) from a PRI value (`0..191`).

- ABI: `x0 = pri` (`0..191`) -> `x0 = severity` (`0..7`).
- Edge cases: `0 -> 0` (emerg); `34 -> 2` (crit); `165 -> 5` (notice); `191 -> 7` (debug).
