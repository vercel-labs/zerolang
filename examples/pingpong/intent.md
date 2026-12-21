# Intent: pingpong

## Purpose

Serve fixed HTTP/1.1 `200 OK` responses with body `pong` on `127.0.0.1:3000` from a standalone 6,349-byte hand-authored Linux x86-64 static PIE `W^X` ELF64 executable (`src/x86_64/pingpong.hex`). Every header byte and x86-64 instruction is authored directly with no compiler, assembler, linker, or catalog items.

## Users

- Developers and evaluators checking standalone network servers under `zero verify-elf` with per-project `allowed_syscalls`
- Verification and SMT proof workflows combining whole-image `verify-elf` checks with `zero --experimental=prove` on pure request-handling leaves

## Behavior and priorities

1. Static PIE `ET_DYN` ELF64 image with strict `W^X`, read-only segment (`0x0000..0x0125`) for ELF headers and the 61-byte HTTP response, 4 KiB unmapped virtual guard gap (`0x1000..0x1fff`), executable segment (`0x2000..0x28cd`) holding `server_main` (2,010 bytes, zero `ret` instructions) and 6 Z3-proved pure leaves (`http_eoh_scan`, `classify_read`, `classify_write`, `calc_deadline_ms`, `check_timeout`, `release_tracked_count`, 243 bytes total), and non-executable stack (`PT_GNU_STACK` `PF_R|PF_W`)
2. Inline Linux syscalls restricted to the 15-entry `allowed_syscalls` allowlist in `project.json` (`rt_sigaction`, `socket`, `setsockopt`, `bind`, `listen`, `epoll_create1`, `epoll_ctl`, `clock_gettime`, `epoll_wait`, `read`, `write`, `shutdown`, `close`, `accept4`, `exit_group`), each statically proved constant by `zero verify-elf`
3. Robust concurrent handling of keep-alive-less clients:
   - `SIGPIPE` is ignored via `rt_sigaction` so early disconnects or resets return `-EPIPE` without terminating the server
   - `accept4(..., SOCK_NONBLOCK)` is budgeted to 64 accepts per `epoll_wait` wakeup so a connect flood cannot starve tracked clients or the timeout sweep
   - On `EMFILE`/`ENFILE`, the server evicts the oldest tracked client or pauses `lfd` in `epoll` for 50 ms when no tracked client exists, preventing level-triggered busy spins
   - Tracked client slots are capped at 1,000 (all fds `< 1024`), evicting the oldest tracked client when full so silent-client floods cannot lock out new connections
   - `read()`, `write()`, and `accept4()` retry on `-EINTR`, partial `write()` loops to completion, and `-EAGAIN` on `write()` arms `EPOLLOUT` with per-fd write progress `wpos[fd]`
   - After writing all 61 response bytes, the server calls `shutdown(SHUT_WR)` and drains up to 16 KiB of unread bytes before `close()` so requests larger than 1,024 bytes do not trigger TCP `RST`
   - Total request headers per connection are capped at 8,192 bytes (`rbytes[fd]`)
4. Request header framing uses the pure leaf `http_eoh_scan` (4-state `\r\n\r\n` DFA) proved by Z3 via `zero --experimental=prove`

## Timeout semantics

Each tracked connection receives a **fixed 3,000 ms total-connection deadline** (`accept_ms + 3000`, computed at millisecond resolution via `clock_gettime(CLOCK_MONOTONIC)` as `tv_sec * 1000 + tv_nsec / 1_000_000`). The deadline is intentionally a total-connection deadline rather than an idle-resetting timer so slowloris trickle clients sending one byte every second are still closed at 3,000 ms. When any client is tracked, `epoll_wait` uses a 250 ms timeout and sweeps expired slots every 250 ms (closing strictly at or after 3,000 ms and never early).

## Resource budgets

- Total packed ELF64 size: 6,349 bytes (2,253 bytes executable code, 61 bytes read-only response data, 232 bytes ELF headers, 3,803 bytes page-alignment zero gap)
- Fixed stack frame: 18 KiB (`0x4800` bytes) holding `buf[1024]`, `events[64]`, syscall scratch, `state[1024]`, `wpos[1024]`, `deadline_ms[1024]`, `rbytes[1024]`, and `gen[1024]`
- Active tracked client slots: capped at 1,000 with `fd < 1024` bounds guard
- Per-connection header byte cap: 8,192 bytes

## Out of scope

- HTTP keep-alive, request routing, TLS, or dynamic response generation
- Non-Linux or non-x86-64 hosts
- Multi-process or multi-threaded workers

## Edge-case rulings

- A client that connects and sends nothing is tracked in `epoll` without blocking other clients and closed at `>= 3,000 ms` (within 250 ms sweep granularity)
- A client that streams more than 8,192 header bytes without `\r\n\r\n` is closed immediately
- A client that sends a request larger than 1,024 bytes (or trailing body bytes) receives all 61 response bytes cleanly via `shutdown(SHUT_WR)` plus receive-buffer drain before `close()`
- A client flood of 1,000+ silent connections triggers oldest-client eviction rather than rejecting new connections
- `EMFILE`/`ENFILE` evicts the oldest tracked client or backs off `lfd` for 50 ms rather than spinning at 100% CPU
