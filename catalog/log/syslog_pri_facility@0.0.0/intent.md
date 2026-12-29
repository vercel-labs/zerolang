# log/syslog_pri_facility@0.0.0

## x86_64

Extract the RFC 5424 §6.2.1 syslog facility (`pri >> 3`, `0..23`) from a PRI value (`0..191`).

- ABI: `rdi = pri` (`0..191`) -> `rax = facility` (`0..23`).
- Edge cases: `0 -> 0`; `7 -> 0`; `34 -> 4`; `165 -> 20`; `191 -> 23`.

## arm64

Extract the RFC 5424 §6.2.1 syslog facility (`pri >> 3`, `0..23`) from a PRI value (`0..191`).

- ABI: `x0 = pri` (`0..191`) -> `x0 = facility` (`0..23`).
- Edge cases: `0 -> 0`; `7 -> 0`; `34 -> 4`; `165 -> 20`; `191 -> 23`.
