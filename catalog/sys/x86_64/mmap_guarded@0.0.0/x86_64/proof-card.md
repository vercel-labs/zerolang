# sys/mmap_guarded@0.0.0 proof card

Straight-line guarded syscall primitive (29 bytes). Rejects `rsi == 0` and `(dl & 4) != 0` before `syscall` (`eax = 9`). Zero stack usage; preserves all callee-saved registers.
