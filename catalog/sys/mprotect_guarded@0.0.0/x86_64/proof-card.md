# sys/mprotect_guarded@0.0.0 proof card

Straight-line guarded syscall primitive (47 bytes). Enforces W^X and alignment before `syscall` (`eax = 10`). Zero stack usage; preserves all callee-saved registers.
