# pingpong

Standalone Linux x86-64 static PIE HTTP/1.1 ping-pong server written directly as instruction-framed hex bytes (`src/x86_64/pingpong.hex`) with zero catalog items.

## Layout and byte counts

- Total packed ELF64 size: 6,349 bytes (`0x18cd`)
- ELF64 header and 3 program headers (`PT_LOAD R`, `PT_LOAD R|X`, `PT_GNU_STACK R|W`): 232 bytes (`0x0000..0x00e7`)
- Read-only HTTP/1.1 response: 61 bytes (`0x00e8..0x0124`):
  `HTTP/1.1 200 OK\r\nContent-Length: 4\r\nConnection: close\r\n\r\npong`
- Page-alignment zero gap (`0x0125..0x0fff`, filled by `zero pack`): 3,803 bytes
- Executable code (`vaddr 0x2000`, after a 4 KiB unmapped guard gap at `0x1000..0x1fff`): 2,253 bytes (`0x08cd`)
  - `server_main`: 2,010 bytes (`0x1000..0x17d9`)
  - `http_eoh_scan`: 85 bytes (`0x17da..0x182e`)
  - `classify_read`: 59 bytes (`0x182f..0x1869`)
  - `classify_write`: 60 bytes (`0x186a..0x18a5`)
  - `calc_deadline_ms`: 8 bytes (`0x18a6..0x18ad`)
  - `check_timeout`: 14 bytes (`0x18ae..0x18bb`)
  - `release_tracked_count`: 17 bytes (`0x18bc..0x18cc`)

## Commands

```sh
zero catalog validate --dir examples/pingpong
zero pack --file examples/pingpong/src/x86_64/pingpong.hex --out /tmp/pingpong --executable
zero verify-elf --elf /tmp/pingpong --project examples/pingpong --layout standalone --require-guard-gaps --json
node --test examples/pingpong/tests/pingpong.test.ts
```

## Verification and proof boundary

- **Allowed syscalls**: `zero verify-elf --layout standalone --require-guard-gaps` checks ELF structure, W^X, NX stack, 4 KiB guard gap, full instruction decoding, return-target soundness, and proves all 26 inline `0f 05` sites in `server_main` load constant syscall numbers in `project.json` `allowed_syscalls`.
- **Proved by `zero --experimental=prove` (Z3, 40 VCs across 6 live-called leaves)**:
  - `http_eoh_scan` (`0x17da`, 85 B, 17 VCs): exact 4-state `\r\n\r\n` DFA fold, `mem_unchanged_all`, state `<= 4`, in-bounds buffer reads `[buf, buf + len)`, and loop termination (`len - rdx`).
  - `classify_read` (`0x182f`, 59 B, 7 VCs): every `read()` return checked, `-EINTR` (`-4`) retried, `-EAGAIN` (`-11`) waited, `<= 8,192 B` total header cap, oversized requests closed (`action == 0`).
  - `classify_write` (`0x186a`, 60 B, 7 VCs): every `write()` return checked, `-EINTR` retried, `-EAGAIN` armed for `EPOLLOUT`, partial writes looped until 61 bytes complete, errors closed.
  - `calc_deadline_ms` (`0x18a6`, 8 B, 2 VCs): exact 3,000 ms timeout lower bound (`deadline_ms - now_ms == 3000`, `deadline_ms >= 3000 > 0`).
  - `check_timeout` (`0x18ae`, 14 B, 3 VCs): inactive slot (`0`) never closed, active slot expires strictly when `now_ms >= deadline_ms` (never early).
  - `release_tracked_count` (`0x18bc`, 17 B, 4 VCs): decrements `active_clients` strictly when `slot_deadline != 0 && active_clients > 0`, preventing double-decrement and underflow.
- **Not expressible in `zero --experimental=prove`**: routines containing `syscall` (`0f 05`), unsigned `div` (`tv_nsec / 1_000_000` in `get_now_ms`), non-terminating event loops (`main_loop`), and OS fd-table liveness. These are covered by `zero verify-elf`, static decode/bounds checks, and live repro tests in `tests/pingpong.test.ts` (including same-batch `[lfd, fd_old]` `EMFILE` eviction).
